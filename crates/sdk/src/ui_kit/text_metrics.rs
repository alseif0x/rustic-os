// SPDX-License-Identifier: Apache-2.0
//! Pixel-accurate advance widths for bundled RusticOS v6 TrueType fonts (`Inter 4.1` 4-weight
//! Sans and `JetBrainsMonoNL` Monospace), enabling exact centering, caret hit-testing, and
//! ellipsis truncation without a compositor round trip.
//!
//! Tables are measured directly from `crates/ui/assets/rustic-sans{,-medium,-semibold,-bold}.ttf`
//! (`unitsPerEm = 2048`) and `crates/ui/assets/rustic-mono.ttf` (`600 / 1000 em` fixed pitch).

use alloc::string::String;

use super::scene::{FAMILY_MONO, FAMILY_SANS, WEIGHT_BOLD, WEIGHT_MEDIUM, WEIGHT_SEMIBOLD};

/// `Inter 4.1` Regular (`rustic-sans.ttf`) advance of `U+0020..=U+007E` in thousandths of an em.
const SANS_REGULAR_ASCII: [u16; 95] = [
    281, 288, 466, 633, 642, 982, 644, 300, 365, 365, 501, 662, 288, 460, 288, 360, 631, 407, 610,
    618, 646, 593, 620, 566, 619, 620, 288, 302, 662, 662, 662, 511, 966, 690, 654, 730, 722, 601,
    590, 746, 743, 269, 571, 672, 565, 903, 753, 765, 639, 765, 644, 642, 646, 744, 690, 985, 682,
    679, 629, 365, 360, 365, 471, 456, 323, 562, 612, 571, 612, 583, 370, 613, 591, 242, 242, 549,
    242, 876, 591, 600, 612, 612, 376, 528, 327, 591, 562, 818, 546, 562, 552, 426, 333, 426, 662,
];

/// `Inter 4.1` Medium (`rustic-sans-medium.ttf`) advance of `U+0020..=U+007E` in thousandths of an em.
const SANS_MEDIUM_ASCII: [u16; 95] = [
    267, 304, 495, 639, 646, 993, 653, 313, 369, 369, 521, 667, 303, 462, 303, 370, 646, 415, 616,
    627, 656, 603, 630, 571, 629, 630, 303, 315, 667, 667, 667, 527, 982, 709, 657, 733, 722, 603,
    589, 748, 745, 272, 575, 688, 565, 913, 756, 767, 642, 769, 648, 646, 653, 740, 709, 1003, 701,
    696, 641, 369, 370, 369, 477, 463, 337, 568, 618, 577, 618, 587, 379, 620, 602, 252, 252, 559,
    252, 888, 602, 604, 618, 618, 387, 539, 340, 602, 575, 829, 557, 575, 559, 440, 346, 440, 667,
];

/// `Inter 4.1` SemiBold (`rustic-sans-semibold.ttf`) advance of `U+0020..=U+007E` in thousandths of an em.
const SANS_SEMIBOLD_ASCII: [u16; 95] = [
    252, 321, 523, 644, 650, 1004, 663, 326, 373, 373, 540, 673, 319, 465, 319, 379, 660, 423, 623,
    636, 666, 612, 640, 576, 640, 640, 319, 329, 673, 673, 673, 543, 999, 728, 659, 737, 722, 605,
    588, 749, 746, 277, 580, 703, 565, 922, 759, 769, 645, 773, 652, 650, 660, 736, 728, 1020, 720,
    713, 652, 373, 379, 373, 481, 469, 351, 574, 624, 583, 624, 591, 389, 625, 612, 262, 262, 569,
    262, 900, 612, 609, 624, 624, 397, 549, 353, 612, 587, 839, 569, 588, 566, 455, 359, 455, 673,
];

/// `Inter 4.1` Bold (`rustic-sans-bold.ttf`) advance of `U+0020..=U+007E` in thousandths of an em.
const SANS_BOLD_ASCII: [u16; 95] = [
    237, 338, 552, 649, 655, 1016, 672, 339, 377, 377, 559, 679, 334, 468, 334, 388, 674, 431, 630,
    646, 676, 622, 649, 582, 651, 649, 334, 343, 679, 679, 679, 560, 1016, 747, 662, 740, 722, 607,
    587, 750, 747, 281, 584, 719, 565, 932, 762, 771, 648, 777, 657, 655, 667, 732, 747, 1038, 738,
    731, 664, 377, 388, 377, 487, 476, 365, 581, 630, 588, 630, 596, 398, 632, 623, 271, 271, 580,
    271, 913, 623, 613, 630, 630, 407, 560, 366, 623, 600, 850, 580, 602, 573, 469, 372, 469, 679,
];

/// Fixed cell advance of `JetBrainsMonoNL` (`rustic-mono{,-bold}.ttf`) in thousandths of an em.
pub const MONO_ADVANCE_MILLI: u16 = 600;

/// Typical fallback advance used for non-ASCII characters outside the ASCII table.
const DEFAULT_SANS_ADVANCE: u16 = 590;

/// Returns the advance width of `ch` in thousandths of an em for `(weight, family)`.
pub const fn char_advance_milli(ch: char, weight: u64, family: u64) -> u16 {
    if matches!(ch, '\r' | '\n' | '\0') {
        return 0;
    }
    if family == FAMILY_MONO {
        return MONO_ADVANCE_MILLI;
    }
    let code = ch as u32;
    if code >= 0x20 && code <= 0x7E {
        let idx = (code - 0x20) as usize;
        return match weight {
            WEIGHT_MEDIUM => SANS_MEDIUM_ASCII[idx],
            WEIGHT_SEMIBOLD => SANS_SEMIBOLD_ASCII[idx],
            WEIGHT_BOLD => SANS_BOLD_ASCII[idx],
            _ => SANS_REGULAR_ASCII[idx],
        };
    }
    match ch {
        '\u{2022}' => match weight {
            WEIGHT_MEDIUM => 533,
            WEIGHT_SEMIBOLD => 503,
            WEIGHT_BOLD => 474,
            _ => 562,
        },
        '\u{2026}' => match weight {
            WEIGHT_MEDIUM => 910,
            WEIGHT_SEMIBOLD => 956,
            WEIGHT_BOLD => 1002,
            _ => 864,
        },
        _ => DEFAULT_SANS_ADVANCE,
    }
}

/// Returns the exact integer cell pitch in pixels for `JetBrainsMonoNL` at `px` size.
pub const fn mono_cell_px(px: u16) -> u64 {
    if px == 0 {
        return 0;
    }
    let cell = (MONO_ADVANCE_MILLI as u64 * px as u64 + 500) / 1000;
    if cell == 0 { 1 } else { cell }
}

/// Estimated rendered width of `text` in logical pixels at `px` size, `weight`, and `family`.
pub fn text_width_family(text: &str, px: u16, weight: u64, family: u64) -> u64 {
    if text.is_empty() || px == 0 {
        return 0;
    }
    if family == FAMILY_MONO {
        let cell = mono_cell_px(px);
        let count = text
            .chars()
            .filter(|&c| !matches!(c, '\r' | '\n' | '\0'))
            .count() as u64;
        return count.saturating_mul(cell);
    }
    let total_milli: u64 = text
        .chars()
        .map(|c| u64::from(char_advance_milli(c, weight, FAMILY_SANS)))
        .sum();
    (total_milli.saturating_mul(u64::from(px)) + 500) / 1000
}

/// Estimated rendered width of proportional Sans `text` in logical pixels at `px` size and `weight`.
pub fn text_width(text: &str, px: u16, weight: u64) -> u64 {
    text_width_family(text, px, weight, FAMILY_SANS)
}

/// Measures the rendered pixel width of the first `char_count` Unicode scalar values of `text`.
pub fn prefix_width(text: &str, char_count: usize, px: u16, weight: u64, family: u64) -> u64 {
    if char_count == 0 || text.is_empty() || px == 0 {
        return 0;
    }
    if family == FAMILY_MONO {
        let cell = mono_cell_px(px);
        let count = text
            .chars()
            .take(char_count)
            .filter(|&c| !matches!(c, '\r' | '\n' | '\0'))
            .count() as u64;
        return count.saturating_mul(cell);
    }
    let total_milli: u64 = text
        .chars()
        .take(char_count)
        .map(|c| u64::from(char_advance_milli(c, weight, FAMILY_SANS)))
        .sum();
    (total_milli.saturating_mul(u64::from(px)) + 500) / 1000
}

/// Maps a horizontal pixel offset `target_x` (relative to text start) to the nearest character
/// boundary index (`0..=text.chars().count()`) using midpoint snapping.
pub fn char_index_at_x_family(
    text: &str,
    target_x: u64,
    px: u16,
    weight: u64,
    family: u64,
) -> usize {
    if target_x == 0 || text.is_empty() || px == 0 {
        return 0;
    }
    if family == FAMILY_MONO {
        let cell = mono_cell_px(px);
        let mut idx = 0usize;
        let mut acc_x = 0u64;
        for ch in text.chars() {
            let adv = if matches!(ch, '\r' | '\n' | '\0') {
                0
            } else {
                cell
            };
            let mid = acc_x.saturating_add(adv.div_ceil(2));
            if target_x < mid {
                return idx;
            }
            acc_x = acc_x.saturating_add(adv);
            idx += 1;
        }
        return idx;
    }
    let px_u64 = u64::from(px);
    let mut total_milli = 0u64;
    let mut prev_px = 0u64;
    let mut idx = 0usize;
    for ch in text.chars() {
        total_milli =
            total_milli.saturating_add(u64::from(char_advance_milli(ch, weight, FAMILY_SANS)));
        let next_px = (total_milli.saturating_mul(px_u64) + 500) / 1000;
        let mid = prev_px.saturating_add(next_px.saturating_sub(prev_px).div_ceil(2));
        if target_x < mid {
            return idx;
        }
        prev_px = next_px;
        idx += 1;
    }
    idx
}

/// Maps a horizontal pixel offset `target_x` in proportional Sans text to the nearest character
/// caret index (`0..=text.chars().count()`).
pub fn char_index_at_x(text: &str, target_x: u64, px: u16, weight: u64) -> usize {
    char_index_at_x_family(text, target_x, px, weight, FAMILY_SANS)
}

/// Truncates `text` with `'…'` (`U+2026`) so its rendered width in `(px, weight, family)` never
/// exceeds `max_w` logical pixels.
pub fn ellipsize_family(text: &str, px: u16, weight: u64, family: u64, max_w: u64) -> String {
    if text_width_family(text, px, weight, family) <= max_w {
        return String::from(text);
    }
    if max_w == 0 || px == 0 {
        return String::new();
    }
    let ellip_milli = u64::from(char_advance_milli('\u{2026}', weight, family));
    let ellip_w = if family == FAMILY_MONO {
        mono_cell_px(px)
    } else {
        (ellip_milli.saturating_mul(u64::from(px)) + 500) / 1000
    };
    if ellip_w > max_w {
        return String::new();
    }

    let mut out = String::new();
    if family == FAMILY_MONO {
        let cell = mono_cell_px(px);
        let mut used = ellip_w;
        for ch in text.chars() {
            let adv = if matches!(ch, '\r' | '\n' | '\0') {
                0
            } else {
                cell
            };
            if used.saturating_add(adv) > max_w {
                break;
            }
            out.push(ch);
            used = used.saturating_add(adv);
        }
    } else {
        let px_u64 = u64::from(px);
        let mut acc_milli = 0u64;
        for ch in text.chars() {
            let adv = u64::from(char_advance_milli(ch, weight, FAMILY_SANS));
            let next_milli = acc_milli.saturating_add(adv);
            let with_ellip = (next_milli
                .saturating_add(ellip_milli)
                .saturating_mul(px_u64)
                + 500)
                / 1000;
            if with_ellip > max_w {
                break;
            }
            out.push(ch);
            acc_milli = next_milli;
        }
    }
    out.push('\u{2026}');
    out
}

/// Truncates proportional Sans `text` with `'…'` so its rendered width never exceeds `max_w`.
pub fn ellipsize(text: &str, px: u16, weight: u64, max_w: u64) -> String {
    ellipsize_family(text, px, weight, FAMILY_SANS, max_w)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui_kit::scene::WEIGHT_REGULAR;

    #[test]
    fn width_is_proportional_weight_aware_and_mono_fixed() {
        assert_eq!(text_width("", 13, WEIGHT_REGULAR), 0);
        assert!(text_width("iiii", 13, WEIGHT_REGULAR) < text_width("MMMM", 13, WEIGHT_REGULAR));

        // Inter 4.1 weights increase monotonically across Regular <= Medium <= SemiBold <= Bold
        // on representative UI labels.
        let reg = text_width("RusticOS Desktop Settings", 13, WEIGHT_REGULAR);
        let med = text_width("RusticOS Desktop Settings", 13, WEIGHT_MEDIUM);
        let semi = text_width("RusticOS Desktop Settings", 13, WEIGHT_SEMIBOLD);
        let bold = text_width("RusticOS Desktop Settings", 13, WEIGHT_BOLD);
        assert!(reg <= med && med <= semi && semi <= bold);
        assert!(reg < bold);

        // JetBrainsMonoNL uses an exact 8px fixed cell pitch at 13px.
        assert_eq!(mono_cell_px(13), 8);
        assert_eq!(
            text_width_family("iiii", 13, WEIGHT_REGULAR, FAMILY_MONO),
            32
        );
        assert_eq!(text_width_family("MMMM", 13, WEIGHT_BOLD, FAMILY_MONO), 32);
    }

    #[test]
    fn char_index_at_x_maps_pixels_to_nearest_caret() {
        let s = "Hello, world!";
        assert_eq!(char_index_at_x(s, 0, 13, WEIGHT_REGULAR), 0);
        let full = text_width(s, 13, WEIGHT_REGULAR);
        assert_eq!(
            char_index_at_x(s, full + 50, 13, WEIGHT_REGULAR),
            s.chars().count()
        );

        // Prefix widths round-trip cleanly back to their exact char index.
        for i in 0..=s.chars().count() {
            let x = prefix_width(s, i, 13, WEIGHT_REGULAR, FAMILY_SANS);
            assert_eq!(char_index_at_x(s, x, 13, WEIGHT_REGULAR), i);
        }

        // Monospace midpoint snapping: 8px cells at 13px -> x=3 -> 0, x=4 -> 1, x=11 -> 1, x=12 -> 2.
        assert_eq!(
            char_index_at_x_family("abcd", 3, 13, WEIGHT_REGULAR, FAMILY_MONO),
            0
        );
        assert_eq!(
            char_index_at_x_family("abcd", 4, 13, WEIGHT_REGULAR, FAMILY_MONO),
            1
        );
        assert_eq!(
            char_index_at_x_family("abcd", 11, 13, WEIGHT_REGULAR, FAMILY_MONO),
            1
        );
        assert_eq!(
            char_index_at_x_family("abcd", 12, 13, WEIGHT_REGULAR, FAMILY_MONO),
            2
        );
    }

    #[test]
    fn ellipsize_fits_within_max_width_for_sans_and_mono() {
        let label = "Network & Egress Firewall Configuration";
        let full_w = text_width(label, 13, WEIGHT_MEDIUM);
        assert_eq!(ellipsize(label, 13, WEIGHT_MEDIUM, full_w), label);

        for max_w in [0u64, 5, 24, 60, 120, 180] {
            let clipped = ellipsize(label, 13, WEIGHT_MEDIUM, max_w);
            assert!(
                text_width(&clipped, 13, WEIGHT_MEDIUM) <= max_w,
                "ellipsized '{clipped}' exceeded max_w={max_w}"
            );
            if max_w >= 24 {
                assert!(clipped.ends_with('\u{2026}'));
            }
        }

        let mono = ellipsize_family("0123456789", 13, WEIGHT_REGULAR, FAMILY_MONO, 40);
        assert_eq!(mono, "0123\u{2026}");
        assert_eq!(
            text_width_family(&mono, 13, WEIGHT_REGULAR, FAMILY_MONO),
            40
        );
    }
}
