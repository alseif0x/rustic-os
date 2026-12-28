// SPDX-License-Identifier: Apache-2.0
//! Advance widths of the system sans font, so apps can centre and fit labels without a
//! compositor round trip. Values mirror `crates/ui/assets/rustic-sans.ttf`.

use super::scene::WEIGHT_BOLD;

/// Advance of `U+0020..=U+007E` in thousandths of an em.
const ASCII_ADVANCE: [u16; 95] = [
    318, 401, 460, 838, 636, 950, 780, 275, 390, 390, 500, 838, 318, 361, 318, 337, 636, 636, 636,
    636, 636, 636, 636, 636, 636, 636, 337, 337, 838, 838, 838, 531, 1000, 684, 686, 698, 770, 632,
    575, 775, 752, 295, 295, 656, 557, 863, 748, 787, 603, 787, 695, 635, 611, 732, 684, 989, 685,
    611, 685, 390, 337, 390, 838, 500, 500, 613, 635, 550, 635, 615, 352, 635, 634, 278, 278, 579,
    278, 974, 634, 612, 635, 635, 411, 521, 392, 634, 592, 818, 592, 592, 525, 636, 337, 636, 838,
];
/// Typical advance used for characters outside the table (accented Latin, Greek).
const DEFAULT_ADVANCE: u16 = 612;

/// Estimated rendered width of `text` in pixels at `px` size and `weight`.
pub fn text_width(text: &str, px: u16, weight: u64) -> u64 {
    text.chars()
        .map(|c| {
            let advance = (c as usize)
                .checked_sub(0x20)
                .and_then(|i| ASCII_ADVANCE.get(i))
                .copied()
                .unwrap_or(DEFAULT_ADVANCE);
            // The renderer rounds each glyph to whole pixels and widens bold by one.
            let bold = u64::from(weight == WEIGHT_BOLD && !c.is_whitespace());
            (u64::from(advance) * u64::from(px) + 500) / 1000 + bold
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui_kit::scene::WEIGHT_REGULAR;

    #[test]
    fn width_is_proportional_and_weight_aware() {
        assert_eq!(text_width("", 13, WEIGHT_REGULAR), 0);
        assert!(text_width("iiii", 13, WEIGHT_REGULAR) < text_width("MMMM", 13, WEIGHT_REGULAR));
        let regular = text_width("a b", 13, WEIGHT_REGULAR);
        assert_eq!(text_width("a b", 13, WEIGHT_BOLD), regular + 2);
    }
}
