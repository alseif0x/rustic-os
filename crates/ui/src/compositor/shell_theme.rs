// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 shell theme palette, accent presets, shell layout configuration,
//! lossless `u64` wire codec, and resolution-independent HiDPI scaling (`M91`).

use crate::color::Color;
use crate::gradient::WallpaperPreset;

use super::ThemeMode;

const fn hex(rgb: u32) -> Color {
    Color::from_argb_u32(0xFF00_0000 | rgb)
}
const fn argb(v: u32) -> Color {
    Color::from_argb_u32(v)
}

/// `(dark_primary, dark_hover, light_primary, light_hover)` RGB table per [`AccentPreset`].
const ACCENT_HEX: [(u32, u32, u32, u32); 5] = [
    (0xE8_703A, 0xF3_8552, 0xD9_5F28, 0xE8_703A), // EmberCopper
    (0x3B_7AD6, 0x5A_93E3, 0x2B_66BF, 0x3B_7AD6), // DeepinAzure
    (0x10_B981, 0x34_D399, 0x05_9669, 0x10_B981), // EmeraldMoss
    (0x8B_5CF6, 0xA7_8BFA, 0x7C_3AED, 0x8B_5CF6), // Amethyst
    (0x94_A3B8, 0xCB_D5E1, 0x47_5569, 0x64_748B), // Graphite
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

/// Built-in Aurora Forge v5 accent color presets.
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
    /// Primary accent color tuned for `dark` (`Obsidian Mist`) or light (`Alabaster Mist`) surfaces.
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

/// Complete persistent Aurora Forge v5 desktop shell appearance and layout configuration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ShellConfig {
    pub accent: AccentPreset,
    pub wallpaper: WallpaperPreset,
    pub layout_mode: ShellLayoutMode,
    pub top_bar_mode: TopBarMode,
    pub controls_side: WindowControlsSide,
}

impl ShellConfig {
    /// Packs all 5 enums into bits `0..40` of a `u64` wire word matching
    /// `UI_OP_GET_SHELL_CONFIG` / `UI_OP_SET_SHELL_CONFIG` bit-for-bit.
    pub const fn pack_u64(self) -> u64 {
        (self.accent as u64)
            | ((self.wallpaper as u64) << 8)
            | ((self.layout_mode as u64) << 16)
            | ((self.top_bar_mode as u64) << 24)
            | ((self.controls_side as u64) << 32)
    }

    /// Decodes a `u64` wire word into a [`ShellConfig`], returning `None` on invalid discriminants.
    pub const fn unpack_u64(word: u64) -> Option<Self> {
        let (
            Some(accent),
            Some(wallpaper),
            Some(layout_mode),
            Some(top_bar_mode),
            Some(controls_side),
        ) = (
            AccentPreset::from_u8((word & 0xFF) as u8),
            wallpaper_from_u8(((word >> 8) & 0xFF) as u8),
            ShellLayoutMode::from_u8(((word >> 16) & 0xFF) as u8),
            TopBarMode::from_u8(((word >> 24) & 0xFF) as u8),
            WindowControlsSide::from_u8(((word >> 32) & 0xFF) as u8),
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
        })
    }

    /// Applies a masked `u64` wire patch (bits `48..54` = update mask matching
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
        let theme = if (mask & (1 << 5)) != 0 {
            match ((packed >> 40) & 0xFF) as u8 {
                1 => Some(ThemeMode::Dark),
                2 => Some(ThemeMode::Light),
                _ => None,
            }
        } else {
            None
        };
        (self, wp_explicit, theme)
    }
}

// 6 triples × 3 ARGB words:
// 0: (canvas_bg, window_bg, title_active)       1: (title_inactive, border_base, border_inactive)
// 2: (specular_top, glass_tint, glass_border)   3: (capsule_bg, capsule_hover, text_primary)
// 4: (text_secondary, text_muted, telemetry_cyan) 5: (success, warn, danger)
type PaletteTable = [(u32, u32, u32); 6];

const DARK_TABLE: PaletteTable = [
    (0xFF0B0E14, 0xFF11151E, 0xFF1A202E),
    (0xFF121620, 0xFF3B4861, 0xFF263042),
    (0x22FFFFFF, 0xDC10141E, 0x28FFFFFF),
    (0x16FFFFFF, 0x2CFFFFFF, 0xFFF1F5F9),
    (0xFFB8C2D1, 0xFF8390A6, 0xFF38BDF8),
    (0xFF22C55E, 0xFFF59E0B, 0xFFEF4444),
];
const LIGHT_TABLE: PaletteTable = [
    (0xFFE9EBEE, 0xFFFFFFFF, 0xFFF3F4F6),
    (0xFFFAFAFB, 0xFFB9BFC7, 0xFFD3D7DC),
    (0xD2FFFFFF, 0xD6F8FAFC, 0x1C0F172A),
    (0x120F172A, 0x240F172A, 0xFF1B1D21),
    (0xFF334155, 0xFF64748B, 0xFF0284C7),
    (0xFF15803D, 0xFFB45309, 0xFFDC2626),
];
const HC_DARK_TABLE: PaletteTable = [
    (0xFF000000, 0xFF000000, 0xFF001F3F),
    (0xFF141414, 0xFF00FFFF, 0xFFFFFF00),
    (0xFF00FFFF, 0xFF000000, 0xFFFFFF00),
    (0xFF1A1A1A, 0xFF004E98, 0xFFFFFFFF),
    (0xFFF0F8FF, 0xFFCBD5E1, 0xFF00FFFF),
    (0xFF00FF66, 0xFFFFFF00, 0xFFFF4D4D),
];
const HC_LIGHT_TABLE: PaletteTable = [
    (0xFFFFFFFF, 0xFFFFFFFF, 0xFFF0F4FF),
    (0xFFE5E7EB, 0xFF000000, 0xFF374151),
    (0xFF000000, 0xFFFFFFFF, 0xFF000000),
    (0xFFE5E7EB, 0xFFBFDBFE, 0xFF000000),
    (0xFF111827, 0xFF1F2937, 0xFF005580),
    (0xFF006622, 0xFF8A4200, 0xFFB91C1C),
];

/// Complete Aurora Forge v5 color palette for Dark (`Obsidian Mist`), Light (`Alabaster Mist`),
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

    /// Computes a full [`ShellPalette`] from `(mode, accent, high_contrast)`.
    pub const fn new(mode: ThemeMode, accent: AccentPreset, high_contrast: bool) -> Self {
        let dark = matches!(mode, ThemeMode::Dark);
        let (t, a, h, s, mix) = if high_contrast && dark {
            (
                HC_DARK_TABLE,
                hex(0x00_FFFF),
                hex(0x7D_F9FF),
                argb(0x4000_FFFF),
                0,
            )
        } else if high_contrast {
            (
                HC_LIGHT_TABLE,
                hex(0x00_33CC),
                hex(0x00_2299),
                argb(0x3000_33CC),
                0,
            )
        } else if dark {
            (
                DARK_TABLE,
                accent.primary(true),
                accent.hover(true),
                accent.subtle_tint(true),
                82,
            )
        } else {
            (
                LIGHT_TABLE,
                accent.primary(false),
                accent.hover(false),
                accent.subtle_tint(false),
                72,
            )
        };
        Self::build(t, a, h, s, mix)
    }

    pub const fn from_theme(mode: ThemeMode, accent: AccentPreset, high_contrast: bool) -> Self {
        Self::new(mode, accent, high_contrast)
    }

    pub const fn from_config(mode: ThemeMode, cfg: ShellConfig, high_contrast: bool) -> Self {
        Self::new(mode, cfg.accent, high_contrast)
    }

    /// Returns `true` when this palette targets bright Light Mode surfaces (`Alabaster Mist`).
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
        border_mix: u8,
    ) -> Self {
        let base_border = argb(t[1].1);
        let border_active = if border_mix == 0 {
            base_border
        } else {
            base_border.lerp(accent, border_mix)
        };
        Self {
            canvas_bg: argb(t[0].0),
            window_bg: argb(t[0].1),
            title_active: argb(t[0].2),
            title_inactive: argb(t[1].0),
            border_active,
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
