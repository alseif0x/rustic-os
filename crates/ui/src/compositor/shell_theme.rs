// SPDX-License-Identifier: Apache-2.0
//! RusticOS Desktop v6 shell theme packs, zero-neon tonal palette, accent presets,
//! shell layout configuration, lossless `u64` wire codec, and resolution-independent HiDPI scaling.

use crate::color::Color;
use crate::gradient::WallpaperPreset;

use super::ThemeMode;

const fn hex(rgb: u32) -> Color {
    Color::from_argb_u32(0xFF00_0000 | rgb)
}
const fn argb(v: u32) -> Color {
    Color::from_argb_u32(v)
}

/// `(dark_primary, dark_hover, light_primary, light_hover)` RGB table per [`AccentPreset`],
/// synchronized identically with `crates/sdk/src/ui_kit/tokens.rs`.
const ACCENT_HEX: [(u32, u32, u32, u32); 5] = [
    (0xE9_5420, 0xF4_6D3B, 0xD0_4818, 0xE9_5420), // EmberCopper (Yaru Copper)
    (0x35_84E4, 0x52_9BF0, 0x2B_66BF, 0x35_84E4), // DeepinAzure (GNOME Azure)
    (0x2E_C27E, 0x4C_D695, 0x1F_8A56, 0x2E_C27E), // EmeraldMoss
    (0x91_41AC, 0xA9_5CC4, 0x7A_3394, 0x91_41AC), // Amethyst
    (0x77_8899, 0x92_A3B4, 0x54_6576, 0x77_8899), // Graphite
];

macro_rules! impl_u8_codec {
    ($ty:ty, $all:expr, $names:expr) => {
        impl $ty {
            pub const ALL: [Self; $all.len()] = $all;

            pub const fn from_u8(v: u8) -> Option<Self> {
                if (v as usize) < Self::ALL.len() {
                    Some(Self::ALL[v as usize])
                } else {
                    None
                }
            }

            pub const fn as_str(self) -> &'static str {
                $names[self as usize]
            }
        }
    };
}

/// Built-in RusticOS v6 curated global theme packs (lockstep with `rustic_sdk::ui_kit::tokens::ThemePack`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ThemePack {
    #[default]
    Obsidian = 0,
    Alabaster = 1,
    TokyoNight = 2,
    CatppuccinMocha = 3,
    Nord = 4,
}

impl_u8_codec!(
    ThemePack,
    [
        Self::Obsidian,
        Self::Alabaster,
        Self::TokyoNight,
        Self::CatppuccinMocha,
        Self::Nord
    ],
    ["obsidian", "alabaster", "tokyo-night", "catppuccin", "nord"]
);

impl ThemePack {
    /// Returns `true` when this theme pack uses dark surfaces.
    pub const fn is_dark(self) -> bool {
        !matches!(self, Self::Alabaster)
    }

    /// Returns the paired coarse [`ThemeMode`] (`Dark` or `Light`).
    pub const fn theme_mode(self) -> ThemeMode {
        if self.is_dark() {
            ThemeMode::Dark
        } else {
            ThemeMode::Light
        }
    }
}

/// Built-in RusticOS accent color presets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AccentPreset {
    EmberCopper = 0,
    #[default]
    DeepinAzure = 1,
    EmeraldMoss = 2,
    Amethyst = 3,
    Graphite = 4,
}

impl_u8_codec!(
    AccentPreset,
    [
        Self::EmberCopper,
        Self::DeepinAzure,
        Self::EmeraldMoss,
        Self::Amethyst,
        Self::Graphite
    ],
    ["ember", "azure", "emerald", "amethyst", "graphite"]
);

impl AccentPreset {
    /// Primary accent color tuned for `dark` or light (`Alabaster`) surfaces.
    pub const fn primary(self, dark: bool) -> Color {
        let row = ACCENT_HEX[self as usize];
        hex(if dark { row.0 } else { row.2 })
    }

    /// Hover-state accent color paired with [`Self::primary`].
    pub const fn hover(self, dark: bool) -> Color {
        let row = ACCENT_HEX[self as usize];
        hex(if dark { row.1 } else { row.3 })
    }

    /// Soft translucent accent tint used for hover pills, active badges, and selection washes.
    pub const fn subtle_tint(self, dark: bool) -> Color {
        self.primary(dark).with_alpha(if dark { 48 } else { 36 })
    }
}

/// Primary desktop bottom shell layout mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ShellLayoutMode {
    #[default]
    FloatingDock = 0,
    FullTaskbar = 1,
}

impl_u8_codec!(
    ShellLayoutMode,
    [Self::FloatingDock, Self::FullTaskbar],
    ["dock", "taskbar"]
);

/// Adaptive top status-bar attachment mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TopBarMode {
    #[default]
    Adaptive = 0,
    AlwaysDocked = 1,
    AlwaysFloating = 2,
}

impl_u8_codec!(
    TopBarMode,
    [Self::Adaptive, Self::AlwaysDocked, Self::AlwaysFloating],
    ["adaptive", "docked", "floating"]
);

/// Horizontal title-bar placement side for Proposal A (`Forge Capsules`) window controls.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum WindowControlsSide {
    #[default]
    Right = 0,
    Left = 1,
}

impl_u8_codec!(
    WindowControlsSide,
    [Self::Right, Self::Left],
    ["right", "left"]
);

const fn wallpaper_from_u8(v: u8) -> Option<WallpaperPreset> {
    match v {
        0 => Some(WallpaperPreset::EmberDusk),
        1 => Some(WallpaperPreset::NordicFjord),
        2 => Some(WallpaperPreset::AlabasterDawn),
        3 => Some(WallpaperPreset::MonolithCarbon),
        _ => None,
    }
}

/// Complete persistent RusticOS desktop shell appearance, global theme pack, and layout config.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ShellConfig {
    pub accent: AccentPreset,
    pub wallpaper: WallpaperPreset,
    pub layout_mode: ShellLayoutMode,
    pub top_bar_mode: TopBarMode,
    pub controls_side: WindowControlsSide,
    pub theme_pack: ThemePack,
}

impl ShellConfig {
    /// Packs all 6 enums into bits `0..48` of a `u64` wire word matching
    /// `UI_OP_GET_SHELL_CONFIG` / `UI_OP_SET_SHELL_CONFIG` bit-for-bit
    /// (`theme_pack == Obsidian (0)` keeps bits `40..48 == 0` for 100% backwards compatibility).
    pub const fn pack_u64(self) -> u64 {
        (self.accent as u64)
            | ((self.wallpaper as u64) << 8)
            | ((self.layout_mode as u64) << 16)
            | ((self.top_bar_mode as u64) << 24)
            | ((self.controls_side as u64) << 32)
            | ((self.theme_pack as u64) << 40)
    }

    /// Decodes a `u64` wire word into a [`ShellConfig`], returning `None` on invalid discriminants.
    pub const fn unpack_u64(word: u64) -> Option<Self> {
        if (word >> 48) != 0 {
            return None;
        }
        let (
            Some(accent),
            Some(wallpaper),
            Some(layout_mode),
            Some(top_bar_mode),
            Some(controls_side),
            Some(theme_pack),
        ) = (
            AccentPreset::from_u8((word & 0xFF) as u8),
            wallpaper_from_u8(((word >> 8) & 0xFF) as u8),
            ShellLayoutMode::from_u8(((word >> 16) & 0xFF) as u8),
            TopBarMode::from_u8(((word >> 24) & 0xFF) as u8),
            WindowControlsSide::from_u8(((word >> 32) & 0xFF) as u8),
            ThemePack::from_u8(((word >> 40) & 0xFF) as u8),
        )
        else {
            return None;
        };
        Some(Self {
            accent,
            wallpaper,
            layout_mode,
            top_bar_mode,
            controls_side,
            theme_pack,
        })
    }

    /// Applies a masked `u64` wire patch (bits `48..55` = update mask matching
    /// `apps/compositor/src/wire/ext.rs`), returning `(updated, wallpaper_explicit, theme_opt)`.
    pub const fn apply_packed_patch(mut self, packed: u64) -> (Self, bool, Option<ThemeMode>) {
        let mask = ((packed >> 48) & 0xFF) as u8;
        let mut wp_explicit = false;
        if (mask & (1 << 0)) != 0
            && let Some(a) = AccentPreset::from_u8((packed & 0xFF) as u8)
        {
            self.accent = a;
        }
        if (mask & (1 << 1)) != 0
            && let Some(wp) = wallpaper_from_u8(((packed >> 8) & 0xFF) as u8)
        {
            self.wallpaper = wp;
            wp_explicit = true;
        }
        if (mask & (1 << 2)) != 0
            && let Some(lm) = ShellLayoutMode::from_u8(((packed >> 16) & 0xFF) as u8)
        {
            self.layout_mode = lm;
        }
        if (mask & (1 << 3)) != 0
            && let Some(tb) = TopBarMode::from_u8(((packed >> 24) & 0xFF) as u8)
        {
            self.top_bar_mode = tb;
        }
        if (mask & (1 << 4)) != 0
            && let Some(cs) = WindowControlsSide::from_u8(((packed >> 32) & 0xFF) as u8)
        {
            self.controls_side = cs;
        }
        let lane5 = ((packed >> 40) & 0xFF) as u8;
        let theme = if (mask & (1 << 6)) != 0 {
            if let Some(pack) = ThemePack::from_u8(lane5) {
                self.theme_pack = pack;
                Some(pack.theme_mode())
            } else {
                None
            }
        } else if (mask & (1 << 5)) != 0 {
            match lane5 {
                1 => {
                    if matches!(self.theme_pack, ThemePack::Alabaster) {
                        self.theme_pack = ThemePack::Obsidian;
                    }
                    Some(ThemeMode::Dark)
                }
                2 => {
                    self.theme_pack = ThemePack::Alabaster;
                    Some(ThemeMode::Light)
                }
                _ => None,
            }
        } else {
            None
        };
        (self, wp_explicit, theme)
    }
}

// 6 triples × 3 ARGB words:
// 0: (canvas_bg, window_bg, title_active)       1: (title_inactive, border_hairline, border_inactive)
// 2: (specular_top, glass_tint, glass_border)   3: (capsule_bg, capsule_hover, text_primary)
// 4: (text_secondary, text_muted, telemetry_cyan) 5: (success, warn, danger)
type PaletteTable = [(u32, u32, u32); 6];

const OBSIDIAN_TABLE: PaletteTable = [
    (0xFF18_181B, 0xFF1E_1E22, 0xFF26_262B),
    (0xFF19_191C, 0xFF3E_3E46, 0xFF2C_2C32),
    (0x18FF_FFFF, 0xDC20_2025, 0x22FF_FFFF),
    (0x16FF_FFFF, 0x28FF_FFFF, 0xFFF4_F4F6),
    (0xFFB4_B6BF, 0xFF84_8794, 0xFF62_A0EA),
    (0xFF57_E389, 0xFFF8_E45C, 0xFFFF_7B63),
];
const ALABASTER_TABLE: PaletteTable = [
    (0xFFE9_EBEE, 0xFFFA_FAFB, 0xFFEB_EBED),
    (0xFFF5_F6F8, 0xFFC5_C9D1, 0xFFD9_DCE2),
    (0xC8FF_FFFF, 0xE4FA_FAFB, 0x1A00_0006),
    (0x1000_0006, 0x1E00_0006, 0xFF24_2429),
    (0xFF52_5660, 0xFF77_7C88, 0xFF1C_71D8),
    (0xFF1F_7A42, 0xFF9C_6200, 0xFFC0_1C28),
];
const TOKYO_NIGHT_TABLE: PaletteTable = [
    (0xFF13_141C, 0xFF1A_1B26, 0xFF1F_2335),
    (0xFF16_161E, 0xFF3B_4261, 0xFF29_2E42),
    (0x1AC0_CAF5, 0xDC1A_1B26, 0x24C0_CAF5),
    (0x16C0_CAF5, 0x28C0_CAF5, 0xFFC0_CAF5),
    (0xFFA9_B1D6, 0xFF56_5F89, 0xFF7D_CFFF),
    (0xFF9E_CE6A, 0xFFE0_AF68, 0xFFF7_768E),
];
const CATPPUCCIN_MOCHA_TABLE: PaletteTable = [
    (0xFF11_111B, 0xFF1E_1E2E, 0xFF25_2537),
    (0xFF18_1825, 0xFF45_475A, 0xFF31_3244),
    (0x1ACD_D6F4, 0xDC1E_1E2E, 0x22CD_D6F4),
    (0x16CD_D6F4, 0x28CD_D6F4, 0xFFCD_D6F4),
    (0xFFBA_C2DE, 0xFF7F_849C, 0xFF89_DCEB),
    (0xFFA6_E3A1, 0xFFF9_E2AF, 0xFFF3_8BA8),
];
const NORD_TABLE: PaletteTable = [
    (0xFF24_2933, 0xFF2E_3440, 0xFF34_3B49),
    (0xFF27_2C36, 0xFF4C_566A, 0xFF3B_4252),
    (0x18EC_EFF4, 0xDC2E_3440, 0x20EC_EFF4),
    (0x16EC_EFF4, 0x28EC_EFF4, 0xFFEC_EFF4),
    (0xFFD8_DEE9, 0xFF88_92A6, 0xFF81_A1C1),
    (0xFFA3_BE8C, 0xFFEB_CB8B, 0xFFBF_616A),
];
const HC_DARK_TABLE: PaletteTable = [
    (0xFF00_0000, 0xFF00_0000, 0xFF00_1F3F),
    (0xFF14_1414, 0xFF00_FFFF, 0xFFFF_FF00),
    (0xFF00_FFFF, 0xFF00_0000, 0xFFFF_FF00),
    (0xFF1A_1A1A, 0xFF00_4E98, 0xFFFF_FFFF),
    (0xFFF0_F8FF, 0xFFCB_D5E1, 0xFF00_FFFF),
    (0xFF00_FF66, 0xFFFF_FF00, 0xFFFF_4D4D),
];
const HC_LIGHT_TABLE: PaletteTable = [
    (0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFF0_F4FF),
    (0xFFE5_E7EB, 0xFF00_0000, 0xFF37_4151),
    (0xFF00_0000, 0xFFFF_FFFF, 0xFF00_0000),
    (0xFFE5_E7EB, 0xFFBF_DBFE, 0xFF00_0000),
    (0xFF11_1827, 0xFF1F_2937, 0xFF00_5580),
    (0xFF00_6622, 0xFF8A_4200, 0xFFB9_1C1C),
];

/// Complete RusticOS v6 zero-neon shell color palette for all 5 curated [`ThemePack`]s
/// and High-Contrast accessibility rendering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ShellPalette {
    pub canvas_bg: Color,
    pub window_bg: Color,
    pub title_active: Color,
    pub title_inactive: Color,
    pub border_active: Color,
    pub border_inactive: Color,
    pub specular_top: Color,
    pub glass_tint: Color,
    pub glass_border: Color,
    pub capsule_bg: Color,
    pub capsule_hover: Color,
    pub capsule_close_hover: Color,
    pub text_primary: Color,
    pub text_secondary: Color,
    pub text_muted: Color,
    pub accent: Color,
    pub accent_hover: Color,
    pub accent_subtle: Color,
    pub telemetry_cyan: Color,
    pub success: Color,
    pub warn: Color,
    pub danger: Color,
}

impl ShellPalette {
    /// Crimson hover pill fill (`#E14949`) shared across all themes for the Close capsule.
    pub const CLOSE_HOVER_CRIMSON: Color = hex(0xE1_4949);

    /// Computes a full [`ShellPalette`] for a curated [`ThemePack`], [`AccentPreset`], and
    /// accessibility high-contrast mode. Active window borders stay calm neutral `border_hairline`.
    pub const fn for_pack(pack: ThemePack, accent: AccentPreset, high_contrast: bool) -> Self {
        let dark = pack.is_dark();
        let (t, a, h, s) = if high_contrast && dark {
            (
                HC_DARK_TABLE,
                hex(0x00_FFFF),
                hex(0x7D_F9FF),
                argb(0x4000_FFFF),
            )
        } else if high_contrast {
            (
                HC_LIGHT_TABLE,
                hex(0x00_33CC),
                hex(0x00_2299),
                argb(0x3000_33CC),
            )
        } else {
            let table = match pack {
                ThemePack::Obsidian => OBSIDIAN_TABLE,
                ThemePack::Alabaster => ALABASTER_TABLE,
                ThemePack::TokyoNight => TOKYO_NIGHT_TABLE,
                ThemePack::CatppuccinMocha => CATPPUCCIN_MOCHA_TABLE,
                ThemePack::Nord => NORD_TABLE,
            };
            (
                table,
                accent.primary(dark),
                accent.hover(dark),
                accent.subtle_tint(dark),
            )
        };
        Self::build(t, a, h, s)
    }

    /// Computes a full [`ShellPalette`] from `(mode, accent, high_contrast)`.
    pub const fn new(mode: ThemeMode, accent: AccentPreset, high_contrast: bool) -> Self {
        let pack = match mode {
            ThemeMode::Dark => ThemePack::Obsidian,
            ThemeMode::Light => ThemePack::Alabaster,
        };
        Self::for_pack(pack, accent, high_contrast)
    }

    pub const fn from_theme(mode: ThemeMode, accent: AccentPreset, high_contrast: bool) -> Self {
        Self::new(mode, accent, high_contrast)
    }

    pub const fn for_config(mode: ThemeMode, cfg: ShellConfig, high_contrast: bool) -> Self {
        let pack = match mode {
            ThemeMode::Light => ThemePack::Alabaster,
            ThemeMode::Dark => match cfg.theme_pack {
                ThemePack::Alabaster => ThemePack::Obsidian,
                other => other,
            },
        };
        Self::for_pack(pack, cfg.accent, high_contrast)
    }

    pub const fn from_config(mode: ThemeMode, cfg: ShellConfig, high_contrast: bool) -> Self {
        Self::for_config(mode, cfg, high_contrast)
    }

    /// Returns `true` when this palette targets bright Light Mode surfaces (`Alabaster`).
    pub const fn is_light(&self) -> bool {
        (self.window_bg.r as u32 * 299
            + self.window_bg.g as u32 * 587
            + self.window_bg.b as u32 * 114)
            >= 128_000
    }

    /// Returns `true` when this palette was constructed for High-Contrast accessibility mode.
    pub const fn is_high_contrast(&self) -> bool {
        self.glass_tint.a == 255
    }

    const fn build(
        t: PaletteTable,
        accent: Color,
        accent_hover: Color,
        accent_subtle: Color,
    ) -> Self {
        Self {
            canvas_bg: argb(t[0].0),
            window_bg: argb(t[0].1),
            title_active: argb(t[0].2),
            title_inactive: argb(t[1].0),
            border_active: argb(t[1].1),
            border_inactive: argb(t[1].2),
            specular_top: argb(t[2].0),
            glass_tint: argb(t[2].1),
            glass_border: argb(t[2].2),
            capsule_bg: argb(t[3].0),
            capsule_hover: argb(t[3].1),
            capsule_close_hover: Self::CLOSE_HOVER_CRIMSON,
            text_primary: argb(t[3].2),
            text_secondary: argb(t[4].0),
            text_muted: argb(t[4].1),
            accent,
            accent_hover,
            accent_subtle,
            telemetry_cyan: argb(t[4].2),
            success: argb(t[5].0),
            warn: argb(t[5].1),
            danger: argb(t[5].2),
        }
    }
}

/// Converts logical density-independent pixels (`px`) to physical pixels at `scale_pct`
/// (clamped to `100..=200`), guaranteeing at least `1px` whenever `px > 0`.
pub const fn dp(px: u32, scale_pct: u32) -> u32 {
    if px == 0 {
        return 0;
    }
    let scale = if scale_pct < 100 {
        100
    } else if scale_pct > 200 {
        200
    } else {
        scale_pct
    };
    let scaled = px.saturating_mul(scale).saturating_add(50) / 100;
    if scaled == 0 { 1 } else { scaled }
}
