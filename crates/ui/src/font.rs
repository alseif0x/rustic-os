// SPDX-License-Identifier: Apache-2.0
//! Pure embedded 8x16 Unicode bitmap font covering ASCII, Latin-1/Spanish, Greek,
//! and CJK scripts with zero replacement characters on valid `W2` codepoints.

mod ascii;
mod cjk;
mod latin_greek;

use crate::color::Color;
use crate::surface::{Rect, Surface};

/// Fixed horizontal cell width in pixels.
pub const GLYPH_WIDTH: u32 = 8;
/// Fixed vertical cell height in pixels.
pub const GLYPH_HEIGHT: u32 = 16;

/// Result of looking up a single Unicode scalar value in the embedded bitmap font.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GlyphLookup {
    /// 16 bitmap rows (MSB = leftmost column 0, LSB = rightmost column 7).
    pub rows: [u8; 16],
    /// `true` only for `U+FFFD`, control characters, or unsupported/unassigned codepoints.
    pub replaced: bool,
}

/// Metrics returned by [`draw_text`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TextStats {
    pub width: u32,
    pub height: u32,
    pub codepoints: u32,
    pub replaced_count: u32,
}

/// Resolves `ch` to its 8x16 bitmap representation.
pub fn lookup_glyph(ch: char) -> GlyphLookup {
    if ch == '\u{FFFD}' || ch.is_control() {
        return GlyphLookup {
            rows: ascii::REPLACEMENT_GLYPH,
            replaced: true,
        };
    }
    if let Some(rows) = ascii::lookup_ascii(ch) {
        return GlyphLookup {
            rows,
            replaced: false,
        };
    }
    if let Some(rows) = latin_greek::lookup_latin_and_punct(ch) {
        return GlyphLookup {
            rows,
            replaced: false,
        };
    }
    if let Some(rows) = latin_greek::lookup_greek(ch) {
        return GlyphLookup {
            rows,
            replaced: false,
        };
    }
    if let Some(rows) = cjk::lookup_cjk(ch) {
        return GlyphLookup {
            rows,
            replaced: false,
        };
    }
    GlyphLookup {
        rows: ascii::REPLACEMENT_GLYPH,
        replaced: true,
    }
}

/// Measures the rendered pixel `(width, height)` of `text` using fixed 8x16 cells.
pub fn measure_text(text: &str) -> (u32, u32) {
    if text.is_empty() {
        return (0, 0);
    }
    let mut cur_col: u32 = 0;
    let mut max_col: u32 = 0;
    let mut lines: u32 = 1;

    for ch in text.chars() {
        match ch {
            '\r' => {}
            '\n' => {
                lines = lines.saturating_add(1);
                cur_col = 0;
            }
            '\t' => {
                cur_col = (cur_col / 4 + 1).saturating_mul(4);
                max_col = max_col.max(cur_col);
            }
            _ => {
                cur_col = cur_col.saturating_add(1);
                max_col = max_col.max(cur_col);
            }
        }
    }

    (
        max_col.saturating_mul(GLYPH_WIDTH),
        lines.saturating_mul(GLYPH_HEIGHT),
    )
}

/// Renders UTF-8 `text` onto `surface` starting at `(x, y)` in `color`, optionally clipped
/// to `clip`, and returns rendered dimensions and replacement statistics.
pub fn draw_text(
    surface: &mut Surface,
    x: i32,
    y: i32,
    color: Color,
    text: &str,
    clip: Option<Rect>,
) -> TextStats {
    if text.is_empty() {
        return TextStats::default();
    }

    let eff_clip = match clip {
        Some(c) => match c.intersect(surface.bounds()) {
            Some(vis) => vis,
            None => {
                // Still compute deterministic text stats even when wholly clipped out.
                return stats_only(text);
            }
        },
        None => surface.bounds(),
    };

    let mut cur_col: u32 = 0;
    let mut max_col: u32 = 0;
    let mut line: u32 = 0;
    let mut codepoints: u32 = 0;
    let mut replaced_count: u32 = 0;

    for ch in text.chars() {
        match ch {
            '\r' => {}
            '\n' => {
                line = line.saturating_add(1);
                cur_col = 0;
            }
            '\t' => {
                cur_col = (cur_col / 4 + 1).saturating_mul(4);
                max_col = max_col.max(cur_col);
                codepoints = codepoints.saturating_add(1);
            }
            _ => {
                codepoints = codepoints.saturating_add(1);
                let glyph = lookup_glyph(ch);
                if glyph.replaced {
                    replaced_count = replaced_count.saturating_add(1);
                }
                let gx = x.saturating_add_unsigned(cur_col.saturating_mul(GLYPH_WIDTH));
                let gy = y.saturating_add_unsigned(line.saturating_mul(GLYPH_HEIGHT));
                draw_glyph_bitmap(surface, gx, gy, color, &glyph.rows, eff_clip);
                cur_col = cur_col.saturating_add(1);
                max_col = max_col.max(cur_col);
            }
        }
    }

    TextStats {
        width: max_col.saturating_mul(GLYPH_WIDTH),
        height: line.saturating_add(1).saturating_mul(GLYPH_HEIGHT),
        codepoints,
        replaced_count,
    }
}

fn stats_only(text: &str) -> TextStats {
    let mut cur_col: u32 = 0;
    let mut max_col: u32 = 0;
    let mut line: u32 = 0;
    let mut codepoints: u32 = 0;
    let mut replaced_count: u32 = 0;

    for ch in text.chars() {
        match ch {
            '\r' => {}
            '\n' => {
                line = line.saturating_add(1);
                cur_col = 0;
            }
            '\t' => {
                cur_col = (cur_col / 4 + 1).saturating_mul(4);
                max_col = max_col.max(cur_col);
                codepoints = codepoints.saturating_add(1);
            }
            _ => {
                codepoints = codepoints.saturating_add(1);
                if lookup_glyph(ch).replaced {
                    replaced_count = replaced_count.saturating_add(1);
                }
                cur_col = cur_col.saturating_add(1);
                max_col = max_col.max(cur_col);
            }
        }
    }

    TextStats {
        width: max_col.saturating_mul(GLYPH_WIDTH),
        height: line.saturating_add(1).saturating_mul(GLYPH_HEIGHT),
        codepoints,
        replaced_count,
    }
}

fn draw_glyph_bitmap(
    surface: &mut Surface,
    gx: i32,
    gy: i32,
    color: Color,
    rows: &[u8; 16],
    clip: Rect,
) {
    let cell = Rect::new(gx, gy, GLYPH_WIDTH, GLYPH_HEIGHT);
    if cell.intersect(clip).is_none() {
        return;
    }
    for (row_idx, &bits) in rows.iter().enumerate() {
        if bits == 0 {
            continue;
        }
        let py = gy.saturating_add(row_idx as i32);
        if !(clip.y..clip.bottom()).contains(&py) {
            continue;
        }
        for col in 0..8u8 {
            if (bits & (0x80 >> col)) != 0 {
                let px = gx.saturating_add(i32::from(col));
                if (clip.x..clip.right()).contains(&px) {
                    surface.set_pixel(px, py, color);
                }
            }
        }
    }
}
