// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 layout shell (188px sidebar + footer) and General tab renderer for
//! RusticOS Settings.

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{
        ButtonStyle, FAMILY_SANS, SceneBuilder, ThemePalette, WEIGHT_BOLD, WEIGHT_REGULAR,
        center_text_y, icon,
    },
};

use super::scene_appearance::build_appearance_scene;
use super::scene_bt::build_bluetooth_scene;
use super::scene_compat::build_compat_scene;
use super::scene_hardware::build_hardware_scene;
use super::scene_tabs::{build_network_scene, build_users_scene};
use super::scene_wifi::build_wifi_scene;
use super::*;

pub const NODE_BTN_BROWSER_AUTO: u64 = 140;
pub const NODE_BTN_BROWSER_FIREFOX: u64 = 141;
pub const NODE_BTN_BROWSER_LITE: u64 = 142;

pub const SETTINGS_CHROME_W: u64 = 2;
pub const SETTINGS_CHROME_H: u64 = 36;

pub(super) struct SettingsLayout {
    pub(super) cw: u64,
    pub(super) ch: u64,
    pub(super) sidebar_w: u64,
    pub(super) main_x: u64,
    pub(super) main_w: u64,
    pub(super) footer_y: u64,
}

impl SettingsLayout {
    /// Computes Settings layout directly from client-area dimensions `(client_w, client_h)`.
    pub(super) fn from_client(client_w: u64, client_h: u64) -> Self {
        let cw = client_w.max(460);
        let ch = client_h.max(460);
        let sidebar_w = if cw >= 680 { 188 } else { 118 };
        let main_x = sidebar_w + 10;
        let main_w = cw.saturating_sub(main_x + 12);
        let footer_y = ch.saturating_sub(38);
        Self {
            cw,
            ch,
            sidebar_w,
            main_x,
            main_w,
            footer_y,
        }
    }
}

pub(super) fn active_palette(state: &SettingsState) -> ThemePalette {
    let mut snap = state.shell_theme.clone();
    let dark = !state.theme.eq_ignore_ascii_case("light");
    if snap.dark != dark {
        snap.dark = dark;
        snap.theme_pack = if dark {
            rustic_sdk::ui_kit::ThemePack::Obsidian
        } else {
            rustic_sdk::ui_kit::ThemePack::Alabaster
        };
    }
    snap.palette()
}

pub(super) fn choice_style(active: bool) -> ButtonStyle {
    if active {
        ButtonStyle::ActivePill
    } else {
        ButtonStyle::Secondary
    }
}

pub(super) fn fit_line(text: &str, max_px: u64) -> String {
    let max_chars = (max_px / 8) as usize;
    if text.chars().count() <= max_chars {
        return String::from(text);
    }
    if max_chars <= 3 {
        return text.chars().take(max_chars).collect();
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

#[allow(clippy::too_many_arguments)]
pub(super) fn draw_input(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    id: u64,
    name: &str,
    role: &str,
    node_text: &str,
    node_value: &str,
    display_text: &str,
    is_placeholder: bool,
    focused: bool,
    bounds: (u64, u64, u64, u64),
) {
    draw_input_opts(
        sb,
        pal,
        id,
        name,
        role,
        node_text,
        node_value,
        display_text,
        is_placeholder,
        focused,
        false,
        false,
        bounds,
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn draw_input_opts(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    id: u64,
    name: &str,
    role: &str,
    node_text: &str,
    node_value: &str,
    display_text: &str,
    is_placeholder: bool,
    focused: bool,
    is_password: bool,
    request_focus: bool,
    bounds: (u64, u64, u64, u64),
) {
    let (x, y, w, h) = bounds;
    sb.rounded_rect(x, y, w, h, 8, pal.bg_input);
    let (border, thick) = if focused {
        (pal.accent, 2)
    } else {
        (pal.border_subtle, 1)
    };
    sb.rounded_border(x, y, w, h, 8, thick, border);
    let fg = if is_placeholder {
        pal.text_muted
    } else {
        pal.text_primary
    };
    let shown = fit_line(display_text, w.saturating_sub(14));
    sb.text_px(
        x + 8,
        center_text_y(y, h, 12),
        12,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        fg,
        &shown,
    );
    let actions: &[&str] = match (is_password, request_focus) {
        (true, true) => &[
            "focus",
            "click",
            "set_value",
            "submit",
            "password",
            "focus_request",
        ],
        (true, false) => &["focus", "click", "set_value", "submit", "password"],
        (false, true) => &["focus", "click", "set_value", "submit", "focus_request"],
        (false, false) => &["focus", "click", "set_value", "submit"],
    };
    sb.push_node(
        id, role, name, node_text, node_value, focused, bounds, actions,
    );
}

/// Renders the shared Aurora Forge Settings chrome: translucent left sidebar + page title + footer.
pub(super) fn begin_settings_shell(
    state: &SettingsState,
    client_w: u64,
    client_h: u64,
    section_title: &str,
) -> (SceneBuilder, ThemePalette, SettingsLayout) {
    let pal = active_palette(state);
    let lay = SettingsLayout::from_client(client_w, client_h);
    let mut sb = SceneBuilder::new();

    sb.window_bg(&pal, lay.cw, lay.ch);
    sb.sidebar(&pal, lay.sidebar_w, lay.ch);

    // Sidebar brand header.
    sb.icon(14, 14, 18, icon::SETTINGS, pal.accent);
    let brand_lbl = if lay.sidebar_w >= 160 {
        "Settings"
    } else {
        "Config"
    };
    sb.text_px(
        38,
        15,
        14,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        brand_lbl,
    );
    sb.divider(&pal, 12, 42, lay.sidebar_w.saturating_sub(24));

    // Translucent sidebar navigation with vector icons.
    let item_x = 10u64;
    let item_w = lay.sidebar_w.saturating_sub(20);
    let nav_items: [(u64, &str, u16, &str, SettingsTab); 8] = [
        (
            NODE_TAB_APPEARANCE,
            "TabAppearance",
            icon::SLIDERS,
            if lay.sidebar_w >= 160 {
                "Appearance"
            } else {
                "Look"
            },
            SettingsTab::Appearance,
        ),
        (
            NODE_TAB_GENERAL,
            "TabGeneral",
            icon::SETTINGS,
            "General",
            SettingsTab::General,
        ),
        (
            NODE_TAB_USERS,
            "TabUsers",
            icon::LOGIN,
            "Users",
            SettingsTab::Users,
        ),
        (
            NODE_TAB_NETWORK,
            "TabNetwork",
            icon::ETHERNET,
            "Network",
            SettingsTab::Network,
        ),
        (
            NODE_TAB_WIFI,
            "TabWifi",
            icon::WIFI,
            "Wi-Fi",
            SettingsTab::Wifi,
        ),
        (
            NODE_TAB_BLUETOOTH,
            "TabBluetooth",
            icon::BLUETOOTH,
            if lay.sidebar_w >= 160 {
                "Bluetooth"
            } else {
                "BT"
            },
            SettingsTab::Bluetooth,
        ),
        (
            NODE_TAB_HARDWARE,
            "TabHardware",
            icon::HWDIAG,
            if lay.sidebar_w >= 160 {
                "Hardware"
            } else {
                "HW"
            },
            SettingsTab::Hardware,
        ),
        (
            NODE_TAB_COMPAT,
            "TabCompat",
            icon::SHIELD_CHECK,
            if lay.sidebar_w >= 160 {
                "Compat"
            } else {
                "Apps"
            },
            SettingsTab::Compat,
        ),
    ];
    for (idx, (id, name, ico, label, tab)) in nav_items.into_iter().enumerate() {
        let ny = 52 + (idx as u64) * 34;
        sb.sidebar_item(
            id,
            name,
            ico,
            label,
            state.active_tab == tab,
            item_x,
            ny,
            item_w,
            30,
            &pal,
        );
    }

    // Bottom sidebar action: Switch User.
    let sw_y = lay.ch.saturating_sub(42);
    sb.divider(
        &pal,
        12,
        sw_y.saturating_sub(10),
        lay.sidebar_w.saturating_sub(24),
    );
    sb.sidebar_item(
        NODE_BTN_SWITCH_USER,
        "SwitchUser",
        icon::LOCK,
        if lay.sidebar_w >= 160 {
            "Switch User"
        } else {
            "Switch"
        },
        false,
        item_x,
        sw_y,
        item_w,
        32,
        &pal,
    );

    // Page title in main content header.
    let title_fit = fit_line(section_title, lay.main_w);
    sb.text_px(
        lay.main_x,
        10,
        15,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &title_fit,
    );
    sb.push_node(
        NODE_HEADING,
        "heading",
        "Title",
        "RusticOS Settings",
        "",
        false,
        (lay.main_x, 8, lay.main_w, 20),
        &[],
    );

    (sb, pal, lay)
}

pub(super) fn finish_settings_shell(
    mut sb: SceneBuilder,
    pal: &ThemePalette,
    lay: &SettingsLayout,
    state: &SettingsState,
) -> (Vec<Value>, Vec<Value>) {
    sb.divider(pal, lay.main_x, lay.footer_y.saturating_sub(6), lay.main_w);
    let close_w = 84u64;
    let close_x = lay.cw.saturating_sub(close_w + 12);
    let status_w = close_x.saturating_sub(lay.main_x + 10);
    let status_fit = fit_line(&state.status_line, status_w);
    sb.text_px(
        lay.main_x,
        lay.footer_y + 6,
        12,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_muted,
        &status_fit,
    );
    sb.push_node(
        NODE_STATUS,
        "label",
        "Status",
        &state.status_line,
        "",
        false,
        (lay.main_x, lay.footer_y + 4, status_w, 20),
        &[],
    );
    sb.button(
        NODE_BTN_CLOSE,
        "Close",
        "Close",
        ButtonStyle::Danger,
        close_x,
        lay.footer_y,
        close_w,
        28,
        pal,
    );
    sb.finish("Settings", lay.cw, lay.ch)
}

/// Builds the Settings scene from client-area dimensions `(client_w, client_h)` without
/// subtracting window chrome a second time.
pub fn build_scene_client(
    state: &SettingsState,
    client_w: u64,
    client_h: u64,
) -> (Vec<Value>, Vec<Value>) {
    match state.active_tab {
        SettingsTab::Appearance => build_appearance_scene(state, client_w, client_h),
        SettingsTab::General => build_general_scene(state, client_w, client_h),
        SettingsTab::Users => build_users_scene(state, client_w, client_h),
        SettingsTab::Network => build_network_scene(state, client_w, client_h),
        SettingsTab::Wifi => build_wifi_scene(state, client_w, client_h),
        SettingsTab::Bluetooth => build_bluetooth_scene(state, client_w, client_h),
        SettingsTab::Hardware => build_hardware_scene(state, client_w, client_h),
        SettingsTab::Compat => build_compat_scene(state, client_w, client_h),
    }
}

/// Builds the Settings scene from outer window dimensions `(outer_w, outer_h)`, subtracting
/// window chrome `(2, 36)` once.
pub fn build_scene(state: &SettingsState, outer_w: u64, outer_h: u64) -> (Vec<Value>, Vec<Value>) {
    build_scene_client(
        state,
        outer_w.saturating_sub(SETTINGS_CHROME_W),
        outer_h.saturating_sub(SETTINGS_CHROME_H),
    )
}

fn build_general_scene(state: &SettingsState, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    let (mut sb, pal, lay) = begin_settings_shell(state, w, h, "General");
    let x = lay.main_x;
    let cw = lay.main_w;
    let inner_x = x + 12;
    let inner_w = cw.saturating_sub(24);

    // Card 1: Keyboard + Theme (y = 32..90).
    sb.card(&pal, x, 32, cw, 58, 10);
    let keymap_text = format!(
        "Keyboard: {}   |   Theme: {}",
        state.keymap.to_ascii_uppercase(),
        state.theme.to_ascii_uppercase()
    );
    sb.text_px(
        inner_x,
        37,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line(&keymap_text, inner_w),
    );
    sb.push_node(
        NODE_KEYMAP_LABEL,
        "label",
        "KeymapLabel",
        &keymap_text,
        "",
        false,
        (inner_x, 37, inner_w, 16),
        &[],
    );
    let k_bw = (inner_w.saturating_sub(24)) / 4;
    sb.button(
        NODE_BTN_US,
        "KeymapUS",
        "English (US)",
        choice_style(state.keymap == "us"),
        inner_x,
        59,
        k_bw,
        24,
        &pal,
    );
    sb.button(
        NODE_BTN_ES,
        "KeymapES",
        "Espanol (ES)",
        choice_style(state.keymap == "es"),
        inner_x + k_bw + 8,
        59,
        k_bw,
        24,
        &pal,
    );
    sb.button(
        NODE_BTN_THEME_DARK,
        "ThemeDark",
        "Dark",
        choice_style(state.theme == "dark"),
        inner_x + 2 * (k_bw + 8),
        59,
        k_bw,
        24,
        &pal,
    );
    sb.button(
        NODE_BTN_THEME_LIGHT,
        "ThemeLight",
        "Light",
        choice_style(state.theme == "light"),
        inner_x + 3 * (k_bw + 8),
        59,
        k_bw,
        24,
        &pal,
    );

    // Card 2: Timezone (y = 95..153).
    sb.card(&pal, x, 95, cw, 58, 10);
    let tz_text = format!("Timezone (RTC Clock): {}", state.timezone);
    sb.text_px(
        inner_x,
        100,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line(&tz_text, inner_w),
    );
    let tz_bw = (inner_w.saturating_sub(24)) / 4;
    sb.button(
        NODE_BTN_TZ_UTC,
        "TzUTC",
        "UTC",
        choice_style(state.timezone == "UTC"),
        inner_x,
        122,
        tz_bw,
        24,
        &pal,
    );
    sb.button(
        NODE_BTN_TZ_MADRID,
        "TzMadrid",
        "Madrid",
        choice_style(state.timezone == "Europe/Madrid"),
        inner_x + tz_bw + 8,
        122,
        tz_bw,
        24,
        &pal,
    );
    sb.button(
        NODE_BTN_TZ_NY,
        "TzNewYork",
        "New York",
        choice_style(state.timezone == "America/New_York"),
        inner_x + 2 * (tz_bw + 8),
        122,
        tz_bw,
        24,
        &pal,
    );
    sb.button(
        NODE_BTN_TZ_TOKYO,
        "TzTokyo",
        "Tokyo",
        choice_style(state.timezone == "Asia/Tokyo"),
        inner_x + 3 * (tz_bw + 8),
        122,
        tz_bw,
        24,
        &pal,
    );

    // Card 3: Audio Mixer (y = 158..216).
    sb.card(&pal, x, 158, cw, 58, 10);
    let audio_text = if state.audio_available {
        format!(
            "Audio Mixer: Volume {}% | Tones played: {}",
            state.volume, state.tones
        )
    } else {
        String::from("Audio Mixer: Audio device unavailable")
    };
    sb.text_px(
        inner_x,
        163,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line(&audio_text, inner_w),
    );
    sb.push_node(
        NODE_AUDIO_LABEL,
        "label",
        "AudioLabel",
        &audio_text,
        "",
        false,
        (inner_x, 163, inner_w, 16),
        &[],
    );
    sb.button(
        NODE_BTN_VOL_DOWN,
        "VolDown",
        "Vol -",
        ButtonStyle::Secondary,
        inner_x,
        185,
        82,
        24,
        &pal,
    );
    sb.button(
        NODE_BTN_VOL_UP,
        "VolUp",
        "Vol +",
        ButtonStyle::Secondary,
        inner_x + 90,
        185,
        82,
        24,
        &pal,
    );
    sb.button(
        NODE_BTN_TONE,
        "TestTone",
        "Test Tone",
        ButtonStyle::Primary,
        inner_x + 180,
        185,
        112,
        24,
        &pal,
    );

    // Card 4: Encrypted Vault (y = 221..279).
    sb.card(&pal, x, 221, cw, 58, 10);
    let vault_text = if state.vault_unlocked {
        String::from("Encrypted Vault (/vault): UNLOCKED")
    } else {
        String::from("Encrypted Vault (/vault): LOCKED")
    };
    sb.text_px(
        inner_x,
        226,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        if state.vault_unlocked {
            pal.success
        } else {
            pal.text_primary
        },
        &fit_line(&vault_text, inner_w),
    );
    sb.push_node(
        NODE_VAULT_LABEL,
        "label",
        "VaultLabel",
        &vault_text,
        "",
        false,
        (inner_x, 226, inner_w, 16),
        &[],
    );
    let masked_vault = if state.passphrase.is_empty() {
        String::from("(vault passphrase)")
    } else {
        "*".repeat(state.passphrase.len().min(24))
    };
    let v_btn_w = 94u64;
    let v_in_w = inner_w.saturating_sub(v_btn_w * 2 + 16).max(140);
    draw_input(
        &mut sb,
        &pal,
        NODE_VAULT_INPUT,
        "VaultPassphrase",
        "text_input",
        "",
        &state.passphrase,
        &masked_vault,
        state.passphrase.is_empty(),
        state.focused_input == NODE_VAULT_INPUT,
        (inner_x, 248, v_in_w, 24),
    );
    sb.button(
        NODE_BTN_VAULT_UNLOCK,
        "UnlockVault",
        "Unlock",
        ButtonStyle::Success,
        inner_x + v_in_w + 8,
        248,
        v_btn_w,
        24,
        &pal,
    );
    sb.button(
        NODE_BTN_VAULT_LOCK,
        "LockVault",
        "Lock",
        ButtonStyle::Warning,
        inner_x + v_in_w + v_btn_w + 16,
        248,
        v_btn_w,
        24,
        &pal,
    );

    // Card 5: Account Shadow Password (y = 284..342).
    sb.card(&pal, x, 284, cw, 58, 10);
    let acct_text = format!(
        "Account: {} ({}) — Update Shadow Password:",
        state.username, state.home
    );
    sb.text_px(
        inner_x,
        289,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line(&acct_text, inner_w),
    );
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
    let pw_btn_w = 116u64;
    let pw_in_w = (inner_w.saturating_sub(pw_btn_w + 16)) / 2;
    draw_input(
        &mut sb,
        &pal,
        NODE_OLD_PASS_INPUT,
        "OldPassInput",
        "text_input",
        "",
        &state.old_pass,
        &masked_old,
        state.old_pass.is_empty(),
        state.focused_input == NODE_OLD_PASS_INPUT,
        (inner_x, 311, pw_in_w, 24),
    );
    draw_input(
        &mut sb,
        &pal,
        NODE_NEW_PASS_INPUT,
        "NewPassInput",
        "text_input",
        "",
        &state.new_pass,
        &masked_new,
        state.new_pass.is_empty(),
        state.focused_input == NODE_NEW_PASS_INPUT,
        (inner_x + pw_in_w + 8, 311, pw_in_w, 24),
    );
    sb.button(
        NODE_BTN_PASSWD,
        "UpdatePassword",
        "Save Pass",
        ButtonStyle::Primary,
        inner_x + 2 * pw_in_w + 16,
        311,
        pw_btn_w,
        24,
        &pal,
    );

    // Card 6: Display Resolution & GPU (y = 347..405).
    sb.card(&pal, x, 347, cw, 58, 10);
    let disp_text = format!(
        "Display: {}x{} @ {}Hz ({} | VirGL: {})",
        state.display_width,
        state.display_height,
        state.display_vsync_hz,
        state.display_backend,
        if state.display_virgl { "3D" } else { "2D" }
    );
    sb.text_px(
        inner_x,
        352,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line(&disp_text, inner_w),
    );
    sb.push_node(
        NODE_DISPLAY_LABEL,
        "label",
        "DisplayLabel",
        &disp_text,
        "",
        false,
        (inner_x, 352, inner_w, 16),
        &[],
    );
    let d_bw = (inner_w.saturating_sub(16)) / 3;
    sb.button(
        NODE_BTN_DISP_1024,
        "Disp1024",
        "1024x768",
        choice_style(state.display_width == 1024 && state.display_height == 768),
        inner_x,
        374,
        d_bw,
        24,
        &pal,
    );
    sb.button(
        NODE_BTN_DISP_1280,
        "Disp1280",
        "1280x800",
        choice_style(state.display_width == 1280 && state.display_height == 800),
        inner_x + d_bw + 8,
        374,
        d_bw,
        24,
        &pal,
    );
    sb.button(
        NODE_BTN_DISP_1920,
        "Disp1920",
        "1920x1080",
        choice_style(state.display_width == 1920 && state.display_height == 1080),
        inner_x + 2 * (d_bw + 8),
        374,
        d_bw,
        24,
        &pal,
    );

    // Card 7: Default Browser (y = 410..468).
    sb.card(&pal, x, 410, cw, 58, 10);
    let active_browser = if state.effective_browser == "firefox" {
        "Firefox"
    } else {
        "Lite"
    };
    let browser_text = if state.firefox_available && state.effective_browser != "firefox" {
        format!("Default Browser (active: {active_browser} | Firefox ready)")
    } else {
        format!("Default Browser (active: {active_browser})")
    };
    sb.text_px(
        inner_x,
        415,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line(&browser_text, inner_w),
    );
    let b_bw = (inner_w.saturating_sub(16)) / 3;
    sb.button(
        NODE_BTN_BROWSER_AUTO,
        "BrowserAuto",
        "Auto (Firefox)",
        choice_style(state.default_browser == "auto"),
        inner_x,
        437,
        b_bw,
        24,
        &pal,
    );
    sb.button(
        NODE_BTN_BROWSER_FIREFOX,
        "BrowserFirefox",
        "Firefox",
        choice_style(state.default_browser == "firefox"),
        inner_x + b_bw + 8,
        437,
        b_bw,
        24,
        &pal,
    );
    sb.button(
        NODE_BTN_BROWSER_LITE,
        "BrowserLite",
        "Lite",
        choice_style(state.default_browser == "browser-tab"),
        inner_x + 2 * (b_bw + 8),
        437,
        b_bw,
        24,
        &pal,
    );

    finish_settings_shell(sb, &pal, &lay, state)
}

#[cfg(test)]
mod browser_tests {
    use super::*;
    use alloc::vec;

    struct MockBrowserBus {
        default_browser: String,
        firefox_available: bool,
        linux_running: bool,
        apps_status_err: Option<RBusError>,
        set_config_calls: Vec<String>,
        events: Vec<(u64, &'static str, &'static str)>,
        closed: bool,
    }

    impl Default for MockBrowserBus {
        fn default() -> Self {
            Self {
                default_browser: String::from("auto"),
                firefox_available: true,
                linux_running: true,
                apps_status_err: None,
                set_config_calls: Vec::new(),
                events: Vec::new(),
                closed: false,
            }
        }
    }

    impl MockBrowserBus {
        fn effective(&self) -> &'static str {
            if self.default_browser == "browser-tab" {
                "browser-tab"
            } else if self.linux_running && self.firefox_available {
                "firefox"
            } else {
                "browser-tab"
            }
        }
    }

    impl SettingsBus for MockBrowserBus {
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
                ("ui", "open") => ok(Value::Map(vec![(String::from("window_id"), Value::U64(7))])),
                ("ui", "close") => {
                    self.closed = true;
                    ok(Value::Null)
                }
                ("ui", "poll_event") => {
                    if let Some((node_id, action, arg)) = self.events.first().copied() {
                        self.events.remove(0);
                        ok(Value::Map(vec![
                            (String::from("has_event"), Value::Bool(true)),
                            (String::from("node_id"), Value::U64(node_id)),
                            (String::from("action"), Value::Str(String::from(action))),
                            (String::from("arg"), Value::Str(String::from(arg))),
                        ]))
                    } else {
                        ok(Value::Map(vec![(
                            String::from("has_event"),
                            Value::Bool(false),
                        )]))
                    }
                }
                ("apps", "status") => {
                    if let Some(err) = self.apps_status_err {
                        return Err(err);
                    }
                    ok(Value::Map(vec![
                        (
                            String::from("default_browser"),
                            Value::Str(self.default_browser.clone()),
                        ),
                        (
                            String::from("effective_browser"),
                            Value::Str(String::from(self.effective())),
                        ),
                        (
                            String::from("firefox_available"),
                            Value::Bool(self.firefox_available),
                        ),
                        (
                            String::from("linux_running"),
                            Value::Bool(self.linux_running),
                        ),
                    ]))
                }
                ("apps", "set_config") => {
                    if let Some(db) = req.arg("default_browser").and_then(Value::as_str) {
                        self.default_browser = String::from(db);
                        self.set_config_calls.push(String::from(db));
                    }
                    ok(Value::Map(vec![
                        (String::from("ok"), Value::Bool(true)),
                        (
                            String::from("default_browser"),
                            Value::Str(self.default_browser.clone()),
                        ),
                    ]))
                }
                _ => ok(Value::Null),
            }
        }

        fn sleep_briefly(&mut self) {}
    }

    #[test]
    fn settings_hydrates_default_browser_and_ignores_legacy_errors() {
        let mut bus = MockBrowserBus {
            default_browser: String::from("firefox"),
            firefox_available: true,
            linux_running: true,
            ..MockBrowserBus::default()
        };
        let mut state = SettingsState::default();
        refresh_state(&mut bus, &mut state);
        assert_eq!(state.default_browser, "firefox");
        assert_eq!(state.effective_browser, "firefox");
        assert!(state.firefox_available);

        // Older mock returning NotFound keeps defaults without failing.
        let mut legacy = MockBrowserBus {
            apps_status_err: Some(RBusError::NotFound),
            ..MockBrowserBus::default()
        };
        let mut fallback_state = SettingsState::default();
        refresh_state(&mut legacy, &mut fallback_state);
        assert_eq!(fallback_state.default_browser, "auto");
        assert_eq!(fallback_state.effective_browser, "browser-tab");
        assert!(!fallback_state.firefox_available);
    }

    #[test]
    fn settings_default_browser_pills_call_apps_set_config_and_render_cleanly() {
        let mut bus = MockBrowserBus {
            events: vec![
                (NODE_BTN_BROWSER_FIREFOX, "click", ""),
                (NODE_BTN_BROWSER_LITE, "click", ""),
                (NODE_BTN_BROWSER_AUTO, "click", ""),
                (NODE_BTN_CLOSE, "click", ""),
            ],
            ..MockBrowserBus::default()
        };
        execute(&mut bus, &SettingsConfig::default()).unwrap();
        assert_eq!(
            bus.set_config_calls,
            vec![
                String::from("firefox"),
                String::from("browser-tab"),
                String::from("auto"),
            ]
        );
        assert!(bus.closed);

        // Verify General tab layout has zero node/text overlaps across 800x588 and 600x548.
        let state = SettingsState {
            active_tab: SettingsTab::General,
            default_browser: String::from("auto"),
            effective_browser: String::from("firefox"),
            firefox_available: true,
            ..SettingsState::default()
        };
        for (w, h) in [(800, 588), (600, 548)] {
            let (nodes, cmds) = build_scene(&state, w, h);
            assert!(cmds.len() < 160, "general cmds={} >= 160", cmds.len());
            assert!(
                nodes
                    .iter()
                    .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_BTN_BROWSER_AUTO))
            );
            assert!(
                nodes
                    .iter()
                    .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_BTN_BROWSER_FIREFOX))
            );
            assert!(
                nodes
                    .iter()
                    .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_BTN_BROWSER_LITE))
            );
            assert!(cmds.iter().any(|c| {
                c.get("text")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t.contains("Default Browser (active: Firefox)"))
            }));
            let win = &nodes[0];
            let win_w = win.get("w").and_then(Value::as_u64).unwrap();
            let win_h = win.get("h").and_then(Value::as_u64).unwrap();
            let rects: Vec<(u64, u64, u64, u64, u64)> = nodes
                .iter()
                .skip(1)
                .map(|n| {
                    (
                        n.get("id").and_then(Value::as_u64).unwrap(),
                        n.get("x").and_then(Value::as_u64).unwrap(),
                        n.get("y").and_then(Value::as_u64).unwrap(),
                        n.get("w").and_then(Value::as_u64).unwrap(),
                        n.get("h").and_then(Value::as_u64).unwrap(),
                    )
                })
                .collect();
            for &(id, rx, ry, rw, rh) in &rects {
                assert!(
                    rx + rw <= win_w && ry + rh <= win_h,
                    "node {id} ({rx},{ry},{rw},{rh}) overflows ({win_w}x{win_h})"
                );
            }
            for i in 0..rects.len() {
                for j in (i + 1)..rects.len() {
                    let (ia, ax, ay, aw, ah) = rects[i];
                    let (ib, bx, by, bw, bh) = rects[j];
                    assert!(
                        !(ax < bx + bw && bx < ax + aw && ay < by + bh && by < ay + ah),
                        "nodes {ia} and {ib} overlap at {w}x{h}"
                    );
                }
            }
        }
    }
}
