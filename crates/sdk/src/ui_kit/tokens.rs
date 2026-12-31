// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 color tokens (`Obsidian Slate` Dark / `Alabaster Mist` Light),
//! 5 accent presets, 60 `IconId` constants, window flags, and live `ui.shell_config` sync.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::rbus::{CallRequest, Value};

/// Compositor window creation flags (`ui.open` `"flags"` argument).
pub const WIN_FLAG_FRAMELESS: u64 = 1 << 0;
pub const WIN_FLAG_FULLSCREEN: u64 = 1 << 1;
pub const WIN_FLAG_OVERLAY: u64 = 1 << 2;
pub const WIN_FLAG_CENTERED: u64 = 1 << 3;
pub const WIN_FLAG_ALWAYS_ON_TOP: u64 = 1 << 4;

/// Selectable Aurora Forge v5 accent presets (lockstep with `rustic_ui::AccentPreset`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum AccentKind {
    Copper,
    #[default]
    Azure,
    Emerald,
    Amethyst,
    Graphite,
}

impl AccentKind {
    pub const ALL: [Self; 5] = [
        Self::Copper,
        Self::Azure,
        Self::Emerald,
        Self::Amethyst,
        Self::Graphite,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Copper => "ember",
            Self::Azure => "azure",
            Self::Emerald => "emerald",
            Self::Amethyst => "amethyst",
            Self::Graphite => "graphite",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Copper => "Copper",
            Self::Azure => "Azure",
            Self::Emerald => "Emerald",
            Self::Amethyst => "Amethyst",
            Self::Graphite => "Graphite",
        }
    }

    pub fn from_name(name: &str) -> Self {
        match name {
            "ember" | "copper" => Self::Copper,
            "emerald" | "green" => Self::Emerald,
            "amethyst" | "purple" => Self::Amethyst,
            "graphite" | "slate" => Self::Graphite,
            _ => Self::Azure,
        }
    }

    /// Returns `(primary, hover, dark_soft_tint, light_soft_tint)` ARGB8888 colors.
    pub const fn colors(self) -> (u32, u32, u32, u32) {
        match self {
            Self::Copper => (0xFFE8_703A, 0xFFF2_8452, 0x38E8_703A, 0x24E8_703A),
            Self::Azure => (0xFF3B_7AD6, 0xFF5A_93E3, 0x333B_7AD6, 0x1F3B_7AD6),
            Self::Emerald => (0xFF22_C55E, 0xFF4A_DE80, 0x3822_C55E, 0x2422_C55E),
            Self::Amethyst => (0xFFA8_55F7, 0xFFC0_84FC, 0x38A8_55F7, 0x24A8_55F7),
            Self::Graphite => (0xFF64_748B, 0xFF94_A3B8, 0x3864_748B, 0x2464_748B),
        }
    }
}

/// Complete Aurora Forge v5 semantic palette for either Dark (`Obsidian Slate`) or Light (`Alabaster Mist`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThemePalette {
    pub dark: bool,
    pub accent_kind: AccentKind,
    pub bg_window: u32,
    pub bg_surface: u32,
    pub bg_elevated: u32,
    pub bg_sidebar: u32,
    pub bg_input: u32,
    pub bg_row_alt: u32,
    pub bg_hover: u32,
    pub border_subtle: u32,
    pub border_strong: u32,
    pub text_primary: u32,
    pub text_secondary: u32,
    pub text_muted: u32,
    pub text_on_accent: u32,
    pub accent: u32,
    pub accent_hover: u32,
    pub accent_soft: u32,
    pub success: u32,
    pub success_soft: u32,
    pub warning: u32,
    pub warning_soft: u32,
    pub danger: u32,
    pub danger_soft: u32,
    pub info: u32,
    pub info_soft: u32,
}

impl ThemePalette {
    /// Returns the Aurora Forge palette for `(dark, accent)`.
    pub const fn for_theme(dark: bool, accent_kind: AccentKind) -> Self {
        let (accent, accent_hover, soft_dark, soft_light) = accent_kind.colors();
        if dark {
            Self {
                dark: true,
                accent_kind,
                bg_window: 0xFF11_151E,
                bg_surface: 0xFF17_1C28,
                bg_elevated: 0xFF20_2736,
                bg_sidebar: 0xFF0D_1017,
                bg_input: 0xFF0B_0E14,
                bg_row_alt: 0xFF14_1924,
                bg_hover: 0xFF26_2F42,
                border_subtle: 0xFF26_3042,
                border_strong: 0xFF3B_4861,
                text_primary: 0xFFF1_F5F9,
                text_secondary: 0xFFB8_C2D1,
                text_muted: 0xFF83_90A6,
                text_on_accent: 0xFFFF_FFFF,
                accent,
                accent_hover,
                accent_soft: soft_dark,
                success: 0xFF22_C55E,
                success_soft: 0xFF16_3324,
                warning: 0xFFF5_9E0B,
                warning_soft: 0xFF36_2812,
                danger: 0xFFE1_4949,
                danger_soft: 0xFF38_1A1D,
                info: 0xFF38_BDF8,
                info_soft: 0xFF15_2C3A,
            }
        } else {
            Self {
                dark: false,
                accent_kind,
                bg_window: 0xFFF4_F6FA,
                bg_surface: 0xFFFF_FFFF,
                bg_elevated: 0xFFEA_EEF5,
                bg_sidebar: 0xFFEA_EEF5,
                bg_input: 0xFFFF_FFFF,
                bg_row_alt: 0xFFF8_FAFC,
                bg_hover: 0xFFDF_E6F0,
                border_subtle: 0xFFD0_D8E6,
                border_strong: 0xFFA3_B1C6,
                text_primary: 0xFF12_1722,
                text_secondary: 0xFF47_5569,
                text_muted: 0xFF64_748B,
                text_on_accent: 0xFFFF_FFFF,
                accent,
                accent_hover,
                accent_soft: soft_light,
                success: 0xFF16_A34A,
                success_soft: 0xFFDC_FCE7,
                warning: 0xFFD9_7706,
                warning_soft: 0xFFFE_F3C7,
                danger: 0xFFDC_2626,
                danger_soft: 0xFFFE_E2E2,
                info: 0xFF02_84C7,
                info_soft: 0xFFE0_F2FE,
            }
        }
    }

    pub const fn dark() -> Self {
        Self::for_theme(true, AccentKind::Azure)
    }

    pub const fn light() -> Self {
        Self::for_theme(false, AccentKind::Azure)
    }
}

/// Snapshot of live desktop shell appearance returned by `ui.shell_config`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellThemeSnapshot {
    pub dark: bool,
    pub accent: AccentKind,
    pub wallpaper: String,
    pub layout_mode: String,
    pub top_bar_mode: String,
    pub controls_side: String,
}

impl Default for ShellThemeSnapshot {
    fn default() -> Self {
        Self {
            dark: true,
            accent: AccentKind::Azure,
            wallpaper: String::from("fjord"),
            layout_mode: String::from("dock"),
            top_bar_mode: String::from("adaptive"),
            controls_side: String::from("right"),
        }
    }
}

impl ShellThemeSnapshot {
    pub fn palette(&self) -> ThemePalette {
        ThemePalette::for_theme(self.dark, self.accent)
    }
}

/// Builds an `RBus` request to query `ui.shell_config`.
pub fn query_shell_config_request() -> CallRequest {
    CallRequest {
        service: String::from("ui"),
        action: String::from("shell_config"),
        resource: String::from("service:ui"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

/// Builds an `RBus` request to update one or more fields via `ui.set_shell_config`.
pub fn set_shell_config_request(args: Vec<(String, Value)>) -> CallRequest {
    CallRequest {
        service: String::from("ui"),
        action: String::from("set_shell_config"),
        resource: String::from("service:ui"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

/// Builds an `RBus` request to query the active desktop theme (`ui.theme`).
pub fn query_theme_request() -> CallRequest {
    CallRequest {
        service: String::from("ui"),
        action: String::from("theme"),
        resource: String::from("service:ui"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

/// Parses a `ui.shell_config` (or `ui.set_shell_config`) payload into [`ShellThemeSnapshot`].
pub fn parse_shell_config(payload: &Value) -> ShellThemeSnapshot {
    let mut snap = ShellThemeSnapshot::default();
    if let Some(theme) = payload.get("theme").and_then(Value::as_str) {
        snap.dark = !theme.eq_ignore_ascii_case("light");
    }
    if let Some(accent) = payload.get("accent").and_then(Value::as_str) {
        snap.accent = AccentKind::from_name(accent);
    }
    if let Some(wp) = payload.get("wallpaper").and_then(Value::as_str) {
        snap.wallpaper = String::from(wp);
    }
    if let Some(layout) = payload
        .get("layout")
        .or_else(|| payload.get("layout_mode"))
        .and_then(Value::as_str)
    {
        snap.layout_mode = String::from(layout);
    }
    if let Some(tb) = payload
        .get("topbar")
        .or_else(|| payload.get("top_bar_mode"))
        .and_then(Value::as_str)
    {
        snap.top_bar_mode = String::from(tb);
    }
    if let Some(ctrl) = payload
        .get("controls")
        .or_else(|| payload.get("controls_side"))
        .and_then(Value::as_str)
    {
        snap.controls_side = String::from(ctrl);
    }
    snap
}

/// Builds a `ui.open` request with optional M90 v5 window flags.
pub fn open_window_request(title: &str, x: u64, y: u64, w: u64, h: u64, flags: u64) -> CallRequest {
    let mut args = vec![
        (String::from("title"), Value::Str(String::from(title))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("w"), Value::U64(w)),
        (String::from("h"), Value::U64(h)),
    ];
    if flags != 0 {
        args.push((String::from("flags"), Value::U64(flags)));
    }
    CallRequest {
        service: String::from("ui"),
        action: String::from("open"),
        resource: String::from("service:ui"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

/// Analytic SDF vector icon IDs (lockstep with `rustic_ui::IconId`, `1..=60`).
pub mod icon {
    pub const HEX_LOGO: u16 = 1;
    pub const OVERVIEW: u16 = 2;
    pub const SEARCH: u16 = 3;
    pub const TERMINAL: u16 = 4;
    pub const BROWSER: u16 = 5;
    pub const FILES: u16 = 6;
    pub const EDITOR: u16 = 7;
    pub const STORE: u16 = 8;
    pub const COPILOT: u16 = 9;
    pub const SHIELD: u16 = 10;
    pub const SHIELD_CHECK: u16 = 11;
    pub const SETTINGS: u16 = 12;
    pub const SYSMON: u16 = 13;
    pub const HWDIAG: u16 = 14;
    pub const INSPECTOR: u16 = 15;
    pub const VIEWER: u16 = 16;
    pub const INSTALLER: u16 = 17;
    pub const LOGIN: u16 = 18;
    pub const CLOSE: u16 = 19;
    pub const MINIMIZE: u16 = 20;
    pub const MAXIMIZE: u16 = 21;
    pub const RESTORE: u16 = 22;
    pub const SNAP_GRID: u16 = 23;
    pub const BACK: u16 = 24;
    pub const FORWARD: u16 = 25;
    pub const REFRESH: u16 = 26;
    pub const PLUS: u16 = 27;
    pub const MINUS: u16 = 28;
    pub const CHECK: u16 = 29;
    pub const CHEVRON_LEFT: u16 = 30;
    pub const CHEVRON_RIGHT: u16 = 31;
    pub const CHEVRON_DOWN: u16 = 32;
    pub const WIFI: u16 = 33;
    pub const ETHERNET: u16 = 34;
    pub const BLUETOOTH: u16 = 35;
    pub const VOLUME: u16 = 36;
    pub const VOLUME_MUTE: u16 = 37;
    pub const BATTERY: u16 = 38;
    pub const POWER: u16 = 39;
    pub const LOCK: u16 = 40;
    pub const REBOOT: u16 = 41;
    pub const USB: u16 = 42;
    pub const SUN: u16 = 43;
    pub const MOON: u16 = 44;
    pub const SLIDERS: u16 = 45;
    pub const MORE_DOTS: u16 = 46;
    pub const BELL: u16 = 47;
    pub const BOLT: u16 = 48;
    pub const SNAPSHOT: u16 = 49;
    pub const FOLDER: u16 = 50;
    pub const FILE: u16 = 51;
    pub const CODE: u16 = 52;
    pub const PACKAGE: u16 = 53;
    pub const SSH: u16 = 54;
    pub const TILING: u16 = 55;
    pub const CLIPBOARD: u16 = 56;
    pub const PIN: u16 = 57;
    pub const KEYBOARD: u16 = 58;
    pub const CALENDAR: u16 = 59;
}

/// Returns the cohesive per-application badge ARGB8888 color (lockstep with the Floating Dock)
/// for a given [`icon`] ID, falling back to `accent` for unmapped icons.
pub const fn app_badge_color(icon_id: u16, accent: u32) -> u32 {
    match icon_id {
        icon::TERMINAL => 0xFF10_B981,                    // Emerald
        icon::BROWSER => 0xFF38_BDF8,                     // Sky
        icon::FILES | icon::FOLDER => 0xFF3B_82F6,        // Azure
        icon::EDITOR | icon::CODE => 0xFFF5_9E0B,         // Amber
        icon::STORE | icon::PACKAGE => 0xFF63_66F1,       // Indigo
        icon::COPILOT => 0xFFA8_55F7,                     // Violet
        icon::SHIELD | icon::SHIELD_CHECK => 0xFF22_C55E, // Shield Emerald
        icon::SETTINGS | icon::SLIDERS => 0xFF94_A3B8,    // Slate
        icon::SYSMON => 0xFF06_B6D4,                      // Cyan
        icon::HWDIAG => 0xFFF9_7316,                      // Orange
        icon::INSPECTOR => 0xFF14_B8A6,                   // Teal
        _ => accent,
    }
}

/// Returns a soft translucent squircle fill tinted with `badge_color` for Dark or Light mode.
pub const fn app_badge_tint(badge_color: u32, dark: bool) -> u32 {
    let alpha: u32 = if dark { 0x38 } else { 0x26 };
    (badge_color & 0x00FF_FFFF) | (alpha << 24)
}
