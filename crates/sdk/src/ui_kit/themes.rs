// SPDX-License-Identifier: Apache-2.0
//! RusticOS Desktop v6 design scale tokens and per-theme-pack [`TerminalPalette`] definitions.
//!
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` design constants shared across `ui_kit` widgets,
//! layout primitives, and native RusticOS desktop applications.

use super::tokens::ThemePack;

/// 4dp/8dp spatial grid scale constants (logical `dp`).
pub const SPACE_XS: u64 = 4;
pub const SPACE_SM: u64 = 8;
pub const SPACE_MD: u64 = 12;
pub const SPACE_LG: u64 = 16;
pub const SPACE_XL: u64 = 24;
pub const SPACE_2XL: u64 = 32;

/// Corner radius scale constants (logical `dp`).
pub const RADIUS_XS: u16 = 4;
pub const RADIUS_SM: u16 = 6;
pub const RADIUS_MD: u16 = 8;
pub const RADIUS_LG: u16 = 12;
pub const RADIUS_XL: u16 = 16;
pub const RADIUS_PILL: u16 = 999;

/// Typographic pixel-size scale constants (logical `dp`, paired with bundled Inter 4.1 &
/// JetBrainsMonoNL static TrueType weights).
pub const TYPE_DISPLAY: u16 = 56;
pub const TYPE_TITLE1: u16 = 22;
pub const TYPE_TITLE2: u16 = 17;
pub const TYPE_HEADING: u16 = 14;
pub const TYPE_BODY: u16 = 13;
pub const TYPE_SMALL: u16 = 12;
pub const TYPE_CAPTION: u16 = 11;
pub const TYPE_MONO: u16 = 13;

/// Standard Desktop v6 component geometry defaults (logical `dp`).
pub const HEADER_BAR_H: u64 = 46;
pub const ACTION_ROW_H: u64 = 48;
pub const ACTION_ROW_COMPACT_H: u64 = 40;
pub const INPUT_FIELD_H: u64 = 36;
pub const BUTTON_H: u64 = 34;
pub const CLAMP_MAX_W: u64 = 640;
/// Safe horizontal margin reserved on the window-controls side for compositor Forge Capsules.
pub const CONTROLS_RESERVE_W: u64 = 104;

/// Curated ANSI-16 and canvas colors for terminal emulators, synchronized with [`ThemePack`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TerminalPalette {
    pub bg: u32,
    pub fg: u32,
    pub cursor: u32,
    pub selection_bg: u32,
    /// Standard (`0..=7`) and bright (`8..=15`) ANSI color slots (ARGB8888).
    pub ansi: [u32; 16],
}

impl TerminalPalette {
    /// Returns the curated [`TerminalPalette`] paired with `pack`.
    pub const fn for_pack(pack: ThemePack) -> Self {
        match pack {
            ThemePack::Obsidian => Self {
                bg: 0xFF18_181B,
                fg: 0xFFF4_F4F6,
                cursor: 0xFF35_84E4,
                selection_bg: 0xFF2E_425E,
                ansi: [
                    0xFF1E_1E22, // 0 Black
                    0xFFE0_5A47, // 1 Red
                    0xFF57_E389, // 2 Green
                    0xFFF8_E45C, // 3 Yellow
                    0xFF62_A0EA, // 4 Blue
                    0xFFC0_61CB, // 5 Magenta
                    0xFF5B_C0DE, // 6 Cyan
                    0xFFD4_D6DE, // 7 White
                    0xFF5E_616E, // 8 Bright Black
                    0xFFFF_7B63, // 9 Bright Red
                    0xFF8F_F0A4, // 10 Bright Green
                    0xFFF9_F06B, // 11 Bright Yellow
                    0xFF99_C1F1, // 12 Bright Blue
                    0xFFDC_8ADD, // 13 Bright Magenta
                    0xFF93_E5F2, // 14 Bright Cyan
                    0xFFFF_FFFF, // 15 Bright White
                ],
            },
            ThemePack::Alabaster => Self {
                bg: 0xFFFA_FAFB,
                fg: 0xFF24_2429,
                cursor: 0xFF2B_66BF,
                selection_bg: 0xFFD0_E2F8,
                ansi: [
                    0xFF24_2429, // 0 Black
                    0xFFC0_1C28, // 1 Red
                    0xFF1F_7A42, // 2 Green
                    0xFF9C_6200, // 3 Yellow
                    0xFF1C_71D8, // 4 Blue
                    0xFF7A_3394, // 5 Magenta
                    0xFF0E_7490, // 6 Cyan
                    0xFF6E_7380, // 7 White
                    0xFF52_5660, // 8 Bright Black
                    0xFFE0_1B24, // 9 Bright Red
                    0xFF26_A269, // 10 Bright Green
                    0xFFC2_7803, // 11 Bright Yellow
                    0xFF35_84E4, // 12 Bright Blue
                    0xFF91_41AC, // 13 Bright Magenta
                    0xFF08_91B2, // 14 Bright Cyan
                    0xFF9A_9FA8, // 15 Bright White
                ],
            },
            ThemePack::TokyoNight => Self {
                bg: 0xFF1A_1B26,
                fg: 0xFFC0_CAF5,
                cursor: 0xFF7A_A2F7,
                selection_bg: 0xFF28_3457,
                ansi: [
                    0xFF15_161E, // 0 Black
                    0xFFF7_768E, // 1 Red
                    0xFF9E_CE6A, // 2 Green
                    0xFFE0_AF68, // 3 Yellow
                    0xFF7A_A2F7, // 4 Blue
                    0xFFBB_9AF7, // 5 Magenta
                    0xFF7D_CFFF, // 6 Cyan
                    0xFFA9_B1D6, // 7 White
                    0xFF41_4868, // 8 Bright Black
                    0xFFFF_899D, // 9 Bright Red
                    0xFFB9_F27C, // 10 Bright Green
                    0xFFFF_C777, // 11 Bright Yellow
                    0xFF8D_B0FF, // 12 Bright Blue
                    0xFFCA_A9FA, // 13 Bright Magenta
                    0xFFB4_F9F8, // 14 Bright Cyan
                    0xFFC0_CAF5, // 15 Bright White
                ],
            },
            ThemePack::CatppuccinMocha => Self {
                bg: 0xFF1E_1E2E,
                fg: 0xFFCD_D6F4,
                cursor: 0xFFF5_E0DC,
                selection_bg: 0xFF45_475A,
                ansi: [
                    0xFF45_475A, // 0 Black (Surface1)
                    0xFFF3_8BA8, // 1 Red
                    0xFFA6_E3A1, // 2 Green
                    0xFFF9_E2AF, // 3 Yellow
                    0xFF89_B4FA, // 4 Blue
                    0xFFF5_C2E7, // 5 Magenta (Pink)
                    0xFF94_E2D5, // 6 Cyan (Teal)
                    0xFFBA_C2DE, // 7 White (Subtext1)
                    0xFF58_5B70, // 8 Bright Black (Surface2)
                    0xFFEB_A0AC, // 9 Bright Red (Maroon)
                    0xFFB6_EDB2, // 10 Bright Green
                    0xFFFA_E9C0, // 11 Bright Yellow
                    0xFF9A_C2FC, // 12 Bright Blue
                    0xFFCB_A6F7, // 13 Bright Magenta (Mauve)
                    0xFF89_DCEB, // 14 Bright Cyan (Sky)
                    0xFFCD_D6F4, // 15 Bright White (Text)
                ],
            },
            ThemePack::Nord => Self {
                bg: 0xFF2E_3440,
                fg: 0xFFD8_DEE9,
                cursor: 0xFF88_C0D0,
                selection_bg: 0xFF43_4C5E,
                ansi: [
                    0xFF3B_4252, // 0 Black (Polar Night 1)
                    0xFFBF_616A, // 1 Red (Aurora 0)
                    0xFFA3_BE8C, // 2 Green (Aurora 3)
                    0xFFEB_CB8B, // 3 Yellow (Aurora 2)
                    0xFF81_A1C1, // 4 Blue (Frost 2)
                    0xFFB4_8EAD, // 5 Magenta (Aurora 4)
                    0xFF88_C0D0, // 6 Cyan (Frost 1)
                    0xFFE5_E9F0, // 7 White (Snow Storm 1)
                    0xFF4C_566A, // 8 Bright Black (Polar Night 3)
                    0xFFD0_7079, // 9 Bright Red
                    0xFFB5_CF9E, // 10 Bright Green
                    0xFFF2_D7A1, // 11 Bright Yellow
                    0xFF94_B3D3, // 12 Bright Blue
                    0xFFC5_A2BE, // 13 Bright Magenta
                    0xFF8F_BCBB, // 14 Bright Cyan (Frost 0)
                    0xFFEC_EFF4, // 15 Bright White (Snow Storm 2)
                ],
            },
        }
    }

    /// Returns ANSI color `idx` (`0..=15`), falling back to `self.fg` if out of range.
    pub const fn ansi_color(&self, idx: u8) -> u32 {
        if (idx as usize) < 16 {
            self.ansi[idx as usize]
        } else {
            self.fg
        }
    }
}

impl ThemePack {
    /// Returns the curated [`TerminalPalette`] matching this theme pack.
    pub const fn terminal_palette(self) -> TerminalPalette {
        TerminalPalette::for_pack(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_theme_packs_have_distinct_opaque_terminal_palettes() {
        let mut bgs = [0u32; 5];
        for (idx, pack) in ThemePack::ALL.into_iter().enumerate() {
            let tp = pack.terminal_palette();
            assert_eq!(tp, TerminalPalette::for_pack(pack));
            assert_eq!(tp.bg >> 24, 0xFF);
            assert_eq!(tp.fg >> 24, 0xFF);
            assert_eq!(tp.cursor >> 24, 0xFF);
            assert_eq!(tp.selection_bg >> 24, 0xFF);
            assert_ne!(tp.bg, tp.fg);
            assert_ne!(tp.bg, tp.selection_bg);
            for slot in 0..16u8 {
                let c = tp.ansi_color(slot);
                assert_eq!(c >> 24, 0xFF, "ansi[{slot}] must be opaque for {pack:?}");
            }
            assert_eq!(tp.ansi_color(99), tp.fg);
            bgs[idx] = tp.bg;
        }
        // Every pack has a distinct terminal canvas background.
        for i in 0..bgs.len() {
            for j in (i + 1)..bgs.len() {
                assert_ne!(bgs[i], bgs[j]);
            }
        }
    }

    #[test]
    fn design_scale_constants_follow_v6_grid_and_ramp() {
        assert_eq!(
            (SPACE_XS, SPACE_SM, SPACE_MD, SPACE_LG, SPACE_XL),
            (4, 8, 12, 16, 24)
        );
        assert_eq!(
            (RADIUS_SM, RADIUS_MD, RADIUS_LG, RADIUS_PILL),
            (6, 8, 12, 999)
        );
        assert_eq!(
            (
                TYPE_DISPLAY,
                TYPE_TITLE1,
                TYPE_TITLE2,
                TYPE_HEADING,
                TYPE_BODY,
                TYPE_SMALL,
                TYPE_CAPTION,
                TYPE_MONO
            ),
            (56, 22, 17, 14, 13, 12, 11, 13)
        );
    }
}
