// SPDX-License-Identifier: Apache-2.0
//! RusticOS Desktop v6 curated global theme packs (`Obsidian`, `Alabaster`, `TokyoNight`,
//! `CatppuccinMocha`, `Nord`), 5 accent presets, 90 `IconId` constants, window flags, and live
//! `ui.shell_config` sync.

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
/// Opt-in Desktop v6 unified CSD headerbar (compositor renders Forge Capsules overlay).
pub const WIN_FLAG_UNIFIED_HEADER: u64 = 1 << 5;

/// Curated global RusticOS v6 theme packs (lockstep with `rustic_ui::compositor::ThemePack`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum ThemePack {
    #[default]
    Obsidian = 0,
    Alabaster = 1,
    TokyoNight = 2,
    CatppuccinMocha = 3,
    Nord = 4,
}

impl ThemePack {
    pub const ALL: [Self; 5] = [
        Self::Obsidian,
        Self::Alabaster,
        Self::TokyoNight,
        Self::CatppuccinMocha,
        Self::Nord,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Obsidian => "obsidian",
            Self::Alabaster => "alabaster",
            Self::TokyoNight => "tokyo-night",
            Self::CatppuccinMocha => "catppuccin",
            Self::Nord => "nord",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Obsidian => "Obsidian",
            Self::Alabaster => "Alabaster",
            Self::TokyoNight => "Tokyo Night",
            Self::CatppuccinMocha => "Catppuccin Mocha",
            Self::Nord => "Nord",
        }
    }

    pub const fn is_dark(self) -> bool {
        !matches!(self, Self::Alabaster)
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Obsidian),
            1 => Some(Self::Alabaster),
            2 => Some(Self::TokyoNight),
            3 => Some(Self::CatppuccinMocha),
            4 => Some(Self::Nord),
            _ => None,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("obsidian") {
            Some(Self::Obsidian)
        } else if name.eq_ignore_ascii_case("alabaster") {
            Some(Self::Alabaster)
        } else if name.eq_ignore_ascii_case("tokyo-night")
            || name.eq_ignore_ascii_case("tokyo_night")
            || name.eq_ignore_ascii_case("tokyonight")
        {
            Some(Self::TokyoNight)
        } else if name.eq_ignore_ascii_case("catppuccin")
            || name.eq_ignore_ascii_case("catppuccin-mocha")
            || name.eq_ignore_ascii_case("catppuccin_mocha")
        {
            Some(Self::CatppuccinMocha)
        } else if name.eq_ignore_ascii_case("nord") {
            Some(Self::Nord)
        } else {
            None
        }
    }
}

/// Selectable RusticOS v6 accent presets (lockstep with `rustic_ui::AccentPreset`).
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

    /// Returns `(dark_primary, dark_hover, dark_soft_tint, light_soft_tint)` ARGB8888 colors,
    /// synchronized identically with `crates/ui/src/compositor/shell_theme.rs`.
    pub const fn colors(self) -> (u32, u32, u32, u32) {
        match self {
            Self::Copper => (0xFFE9_5420, 0xFFF4_6D3B, 0x38E9_5420, 0x24D0_4818),
            Self::Azure => (0xFF35_84E4, 0xFF52_9BF0, 0x3335_84E4, 0x1F2B_66BF),
            Self::Emerald => (0xFF2E_C27E, 0xFF4C_D695, 0x382E_C27E, 0x241F_8A56),
            Self::Amethyst => (0xFF91_41AC, 0xFFA9_5CC4, 0x3891_41AC, 0x247A_3394),
            Self::Graphite => (0xFF77_8899, 0xFF92_A3B4, 0x3877_8899, 0x2454_6576),
        }
    }

    /// Returns `(primary, hover, soft_tint)` tuned for `dark` or light (`Alabaster`) surfaces,
    /// synchronized identically with `crates/ui/src/compositor/shell_theme.rs`.
    pub const fn colors_for_mode(self, dark: bool) -> (u32, u32, u32) {
        let (dark_p, dark_h, dark_s, light_s) = self.colors();
        if dark {
            (dark_p, dark_h, dark_s)
        } else {
            let light_p = match self {
                Self::Copper => 0xFFD0_4818,
                Self::Azure => 0xFF2B_66BF,
                Self::Emerald => 0xFF1F_8A56,
                Self::Amethyst => 0xFF7A_3394,
                Self::Graphite => 0xFF54_6576,
            };
            (light_p, dark_p, light_s)
        }
    }
}

/// Complete RusticOS v6 calm tonal semantic palette for all 5 curated [`ThemePack`]s.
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
    /// Returns the RusticOS v6 calm tonal palette for `(pack, accent_kind)`.
    pub const fn for_pack(pack: ThemePack, accent_kind: AccentKind) -> Self {
        let dark = pack.is_dark();
        let (accent, accent_hover, accent_soft) = accent_kind.colors_for_mode(dark);
        match pack {
            ThemePack::Obsidian => Self {
                dark: true,
                accent_kind,
                bg_window: 0xFF1E_1E22,
                bg_surface: 0xFF2C_2C32,
                bg_elevated: 0xFF35_353C,
                bg_sidebar: 0xFF26_262B,
                bg_input: 0xFF18_181B,
                bg_row_alt: 0xFF24_2429,
                bg_hover: 0xFF3B_3B44,
                border_subtle: 0xFF38_3840,
                border_strong: 0xFF4C_4C57,
                text_primary: 0xFFF4_F4F6,
                text_secondary: 0xFFB4_B6BF,
                text_muted: 0xFF84_8794,
                text_on_accent: 0xFFFF_FFFF,
                accent,
                accent_hover,
                accent_soft,
                success: 0xFF57_E389,
                success_soft: 0xFF1E_3628,
                warning: 0xFFF8_E45C,
                warning_soft: 0xFF3A_351E,
                danger: 0xFFFF_7B63,
                danger_soft: 0xFF3D_2120,
                info: 0xFF62_A0EA,
                info_soft: 0xFF1D_2E42,
            },
            ThemePack::Alabaster => Self {
                dark: false,
                accent_kind,
                bg_window: 0xFFFA_FAFB,
                bg_surface: 0xFFFF_FFFF,
                bg_elevated: 0xFFF2_F3F5,
                bg_sidebar: 0xFFEB_EBED,
                bg_input: 0xFFFF_FFFF,
                bg_row_alt: 0xFFF5_F6F8,
                bg_hover: 0xFFE4_E6EA,
                border_subtle: 0xFFD9_DCE2,
                border_strong: 0xFFC5_C9D1,
                text_primary: 0xFF24_2429,
                text_secondary: 0xFF52_5660,
                text_muted: 0xFF77_7C88,
                text_on_accent: 0xFFFF_FFFF,
                accent,
                accent_hover,
                accent_soft,
                success: 0xFF1F_7A42,
                success_soft: 0xFFDC_F5E6,
                warning: 0xFF9C_6200,
                warning_soft: 0xFFFC_F0D2,
                danger: 0xFFC0_1C28,
                danger_soft: 0xFFFC_E0E2,
                info: 0xFF1C_71D8,
                info_soft: 0xFFDF_EEFC,
            },
            ThemePack::TokyoNight => Self {
                dark: true,
                accent_kind,
                bg_window: 0xFF1A_1B26,
                bg_surface: 0xFF24_283B,
                bg_elevated: 0xFF2F_3549,
                bg_sidebar: 0xFF1F_2335,
                bg_input: 0xFF13_141C,
                bg_row_alt: 0xFF1E_202E,
                bg_hover: 0xFF34_3B58,
                border_subtle: 0xFF29_2E42,
                border_strong: 0xFF3B_4261,
                text_primary: 0xFFC0_CAF5,
                text_secondary: 0xFFA9_B1D6,
                text_muted: 0xFF56_5F89,
                text_on_accent: 0xFFFF_FFFF,
                accent,
                accent_hover,
                accent_soft,
                success: 0xFF9E_CE6A,
                success_soft: 0xFF23_3328,
                warning: 0xFFE0_AF68,
                warning_soft: 0xFF35_2D22,
                danger: 0xFFF7_768E,
                danger_soft: 0xFF3A_212B,
                info: 0xFF7D_CFFF,
                info_soft: 0xFF1D_2E40,
            },
            ThemePack::CatppuccinMocha => Self {
                dark: true,
                accent_kind,
                bg_window: 0xFF1E_1E2E,
                bg_surface: 0xFF31_3244,
                bg_elevated: 0xFF3B_3D52,
                bg_sidebar: 0xFF25_2537,
                bg_input: 0xFF18_1825,
                bg_row_alt: 0xFF24_2436,
                bg_hover: 0xFF45_475A,
                border_subtle: 0xFF31_3244,
                border_strong: 0xFF45_475A,
                text_primary: 0xFFCD_D6F4,
                text_secondary: 0xFFBA_C2DE,
                text_muted: 0xFF7F_849C,
                text_on_accent: 0xFFFF_FFFF,
                accent,
                accent_hover,
                accent_soft,
                success: 0xFFA6_E3A1,
                success_soft: 0xFF24_362C,
                warning: 0xFFF9_E2AF,
                warning_soft: 0xFF38_3326,
                danger: 0xFFF3_8BA8,
                danger_soft: 0xFF3B_2430,
                info: 0xFF89_DCEB,
                info_soft: 0xFF1F_3340,
            },
            ThemePack::Nord => Self {
                dark: true,
                accent_kind,
                bg_window: 0xFF2E_3440,
                bg_surface: 0xFF3B_4252,
                bg_elevated: 0xFF43_4C5E,
                bg_sidebar: 0xFF34_3B49,
                bg_input: 0xFF24_2933,
                bg_row_alt: 0xFF33_3A47,
                bg_hover: 0xFF4C_566A,
                border_subtle: 0xFF3B_4252,
                border_strong: 0xFF4C_566A,
                text_primary: 0xFFEC_EFF4,
                text_secondary: 0xFFD8_DEE9,
                text_muted: 0xFF88_92A6,
                text_on_accent: 0xFFFF_FFFF,
                accent,
                accent_hover,
                accent_soft,
                success: 0xFFA3_BE8C,
                success_soft: 0xFF2D_3C34,
                warning: 0xFFEB_CB8B,
                warning_soft: 0xFF3F_3B2E,
                danger: 0xFFBF_616A,
                danger_soft: 0xFF3E_2B32,
                info: 0xFF81_A1C1,
                info_soft: 0xFF2A_394A,
            },
        }
    }

    /// Returns the RusticOS v6 palette for `(dark, accent)` (`Obsidian` / `Alabaster`).
    pub const fn for_theme(dark: bool, accent_kind: AccentKind) -> Self {
        Self::for_pack(
            if dark {
                ThemePack::Obsidian
            } else {
                ThemePack::Alabaster
            },
            accent_kind,
        )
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
    pub theme_pack: ThemePack,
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
            theme_pack: ThemePack::Obsidian,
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
        let pack = if !self.dark {
            ThemePack::Alabaster
        } else {
            match self.theme_pack {
                ThemePack::Alabaster => ThemePack::Obsidian,
                other => other,
            }
        };
        ThemePalette::for_pack(pack, self.accent)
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
    if let Some(pack_name) = payload.get("theme_pack").and_then(Value::as_str)
        && let Some(pack) = ThemePack::from_name(pack_name)
    {
        snap.theme_pack = pack;
        snap.dark = pack.is_dark();
    }
    if let Some(theme) = payload.get("theme").and_then(Value::as_str) {
        snap.dark = !theme.eq_ignore_ascii_case("light");
        if !snap.dark {
            snap.theme_pack = ThemePack::Alabaster;
        } else if matches!(snap.theme_pack, ThemePack::Alabaster) {
            snap.theme_pack = ThemePack::Obsidian;
        }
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

/// Analytic SDF vector icon IDs (lockstep with `rustic_ui::IconId`, `1..=90`).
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
    pub const WIFI_0: u16 = 60;
    pub const WIFI_1: u16 = 61;
    pub const WIFI_2: u16 = 62;
    pub const WIFI_3: u16 = 63;
    pub const WIFI_4: u16 = 64;
    pub const LOCK_OPEN: u16 = 65;
    pub const EYE: u16 = 66;
    pub const EYE_OFF: u16 = 67;
    pub const CHEVRON_UP: u16 = 68;
    pub const CHECK_CIRCLE: u16 = 69;
    pub const SPINNER: u16 = 70;
    pub const WARNING: u16 = 71;
    pub const INFO: u16 = 72;
    pub const TRASH: u16 = 73;
    pub const COPY: u16 = 74;
    pub const EDIT: u16 = 75;
    pub const BRIGHTNESS_LOW: u16 = 76;
    pub const BRIGHTNESS_HIGH: u16 = 77;
    pub const BATTERY_0: u16 = 78;
    pub const BATTERY_25: u16 = 79;
    pub const BATTERY_50: u16 = 80;
    pub const BATTERY_75: u16 = 81;
    pub const BATTERY_100: u16 = 82;
    pub const BATTERY_CHARGING: u16 = 83;
    pub const VOLUME_LOW: u16 = 84;
    pub const VOLUME_MED: u16 = 85;
    pub const VOLUME_HIGH: u16 = 86;
    pub const STAR: u16 = 87;
    pub const STAR_FILLED: u16 = 88;
    pub const DOWNLOAD: u16 = 89;
    pub const BOOKMARK: u16 = 90;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dark_and_light_palettes_contrast_and_accent_sync() {
        let dark = ThemePalette::dark();
        let light = ThemePalette::light();
        assert!(dark.dark && !light.dark);
        assert_ne!(dark.bg_window, light.bg_window);
        assert_ne!(dark.text_primary, light.text_primary);
        assert_eq!((dark.accent, light.accent), (0xFF35_84E4, 0xFF2B_66BF));
        assert_eq!(WIN_FLAG_UNIFIED_HEADER, 1 << 5);

        let tokyo = ThemePalette::for_pack(ThemePack::TokyoNight, AccentKind::Azure);
        let cat = ThemePalette::for_pack(ThemePack::CatppuccinMocha, AccentKind::Amethyst);
        let nord = ThemePalette::for_pack(ThemePack::Nord, AccentKind::Copper);
        assert_eq!(tokyo.bg_window, 0xFF1A_1B26);
        assert_eq!(cat.bg_window, 0xFF1E_1E2E);
        assert_eq!(nord.bg_window, 0xFF2E_3440);
        for pack in ThemePack::ALL {
            assert_eq!(ThemePack::from_name(pack.as_str()), Some(pack));
            assert_eq!(ThemePack::from_u8(pack as u8), Some(pack));
        }

        assert_eq!((icon::WIFI_0, icon::BOOKMARK), (60, 90));
        assert_eq!(app_badge_color(icon::TERMINAL, dark.accent), 0xFF10_B981);
        assert_eq!(app_badge_color(icon::HEX_LOGO, dark.accent), dark.accent);
        assert_eq!(app_badge_tint(0xFF10_B981, true), 0x3810_B981);
        assert_eq!(app_badge_tint(0xFF10_B981, false), 0x2610_B981);

        let payload = Value::Map(vec![
            (String::from("theme"), Value::Str(String::from("light"))),
            (String::from("accent"), Value::Str(String::from("emerald"))),
            (
                String::from("layout_mode"),
                Value::Str(String::from("taskbar")),
            ),
            (
                String::from("controls_side"),
                Value::Str(String::from("left")),
            ),
        ]);
        let snap = parse_shell_config(&payload);
        assert!(!snap.dark && snap.theme_pack == ThemePack::Alabaster);
        assert_eq!(snap.accent, AccentKind::Emerald);
        assert_eq!(snap.layout_mode, "taskbar");
        assert_eq!(snap.controls_side, "left");
        assert_eq!(snap.palette().accent, 0xFF1F_8A56);
    }
}
