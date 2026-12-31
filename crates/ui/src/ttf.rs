// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` TrueType / OpenType (`SFNT`) vector
//! font parser and analytic area-coverage anti-aliased scanline rasterizer.
//!
//! Parses standard SFNT tables (`head`, `maxp`, `hhea`, `hmtx`, `cmap` format 4,
//! `loca` short/long, `glyf` simple + recursive composite outlines with quadratic
//! Bézier curves, and optional `kern` format 0 pair kerning), and delegates outline
//! flattening and exact non-zero-winding trapezoidal coverage rasterization to
//! [`crate::ttf_raster`] with automatic fallback to the built-in multi-script
//! Unicode rasterizer for uncovered codepoints.

use alloc::vec;
use alloc::vec::Vec;

use crate::color::Color;
use crate::font::{GLYPH_HEIGHT, draw_text_aa};
use crate::surface::{Rect, Surface};
pub(crate) use crate::ttf_raster::blit_alpha_glyph;

pub(crate) const MIN_PX_SIZE: u32 = 6;
pub(crate) const MAX_PX_SIZE: u32 = 144;

const SFNT_SCALER_TRUETYPE: u32 = 0x0001_0000;
const SFNT_SCALER_TRUE: u32 = 0x7472_7565; // 'true'
const MAX_GLYPHS: usize = 65_535;
const MAX_CONTOURS: usize = 128;
const MAX_POINTS: usize = 2048;
const MAX_COMPOSITE_DEPTH: u8 = 4;

const COMP_ARG_1_AND_2_ARE_WORDS: u16 = 0x0001;
const COMP_ARGS_ARE_XY_VALUES: u16 = 0x0002;
const COMP_WE_HAVE_A_SCALE: u16 = 0x0008;
const COMP_MORE_COMPONENTS: u16 = 0x0020;
const COMP_WE_HAVE_AN_X_AND_Y_SCALE: u16 = 0x0040;
const COMP_WE_HAVE_A_TWO_BY_TWO: u16 = 0x0080;

/// Errors returned while parsing an untrusted SFNT TrueType font buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TtfError {
    Truncated,
    InvalidMagic,
    MissingTable,
    UnsupportedFormat,
    InvalidGlyph,
}

#[derive(Clone, Copy, Debug)]
struct TableRange {
    offset: usize,
    length: usize,
}

/// Parsed TrueType (`SFNT`) font handle referencing an in-memory `.ttf` byte slice.
#[derive(Clone, Debug)]
pub struct TtfFont<'a> {
    data: &'a [u8],
    units_per_em: u16,
    ascent: i16,
    descent: i16,
    num_glyphs: u16,
    num_hmetrics: u16,
    index_to_loc_format: i16,
    cmap_subtable: TableRange,
    hmtx: TableRange,
    loca: TableRange,
    glyf: TableRange,
    kern_pairs: Option<(TableRange, u16)>,
}

/// Rasterized alpha-coverage glyph bitmap (`0..=255` per pixel).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RasterizedGlyph {
    pub width: u32,
    pub height: u32,
    pub bearing_x: i32,
    pub bearing_y: i32,
    pub advance: i32,
    pub alpha: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct OutlinePoint {
    pub(crate) x: i32,
    pub(crate) y: i32,
    pub(crate) on_curve: bool,
}

impl<'a> TtfFont<'a> {
    /// Parses and validates an SFNT TrueType font from `data`.
    pub fn parse(data: &'a [u8]) -> Result<Self, TtfError> {
        if data.len() < 12 {
            return Err(TtfError::Truncated);
        }
        let scaler = read_u32(data, 0)?;
        if scaler != SFNT_SCALER_TRUETYPE && scaler != SFNT_SCALER_TRUE {
            return Err(TtfError::InvalidMagic);
        }
        let num_tables = usize::from(read_u16(data, 4)?);
        if data.len() < 12 + num_tables * 16 {
            return Err(TtfError::Truncated);
        }

        let mut head = None;
        let mut maxp = None;
        let mut hhea = None;
        let mut hmtx = None;
        let mut cmap = None;
        let mut loca = None;
        let mut glyf = None;
        let mut kern = None;

        for i in 0..num_tables {
            let rec = 12 + i * 16;
            let tag = &data[rec..rec + 4];
            let offset = read_u32(data, rec + 8)? as usize;
            let length = read_u32(data, rec + 12)? as usize;
            if offset
                .checked_add(length)
                .is_none_or(|end| end > data.len())
            {
                return Err(TtfError::Truncated);
            }
            let range = TableRange { offset, length };
            match tag {
                b"head" => head = Some(range),
                b"maxp" => maxp = Some(range),
                b"hhea" => hhea = Some(range),
                b"hmtx" => hmtx = Some(range),
                b"cmap" => cmap = Some(range),
                b"loca" => loca = Some(range),
                b"glyf" => glyf = Some(range),
                b"kern" => kern = Some(range),
                _ => {}
            }
        }

        let head = head.ok_or(TtfError::MissingTable)?;
        let maxp = maxp.ok_or(TtfError::MissingTable)?;
        let hhea = hhea.ok_or(TtfError::MissingTable)?;
        let hmtx = hmtx.ok_or(TtfError::MissingTable)?;
        let cmap = cmap.ok_or(TtfError::MissingTable)?;
        let loca = loca.ok_or(TtfError::MissingTable)?;
        let glyf = glyf.ok_or(TtfError::MissingTable)?;

        if head.length < 54 || maxp.length < 6 || hhea.length < 36 || cmap.length < 4 {
            return Err(TtfError::Truncated);
        }
        let units_per_em = read_u16(data, head.offset + 18)?;
        if units_per_em == 0 {
            return Err(TtfError::UnsupportedFormat);
        }
        let index_to_loc_format = read_i16(data, head.offset + 50)?;
        if index_to_loc_format != 0 && index_to_loc_format != 1 {
            return Err(TtfError::UnsupportedFormat);
        }
        let num_glyphs = read_u16(data, maxp.offset + 4)?;
        if usize::from(num_glyphs) > MAX_GLYPHS {
            return Err(TtfError::UnsupportedFormat);
        }
        let ascent = read_i16(data, hhea.offset + 4)?;
        let descent = read_i16(data, hhea.offset + 6)?;
        let num_hmetrics = read_u16(data, hhea.offset + 34)?;

        let cmap_subtable = find_cmap_format4(data, cmap)?;
        let kern_pairs = kern.and_then(|k| find_kern_format0(data, k));

        Ok(Self {
            data,
            units_per_em,
            ascent,
            descent,
            num_glyphs,
            num_hmetrics,
            index_to_loc_format,
            cmap_subtable,
            hmtx,
            loca,
            glyf,
            kern_pairs,
        })
    }

    /// Returns design `unitsPerEm`.
    pub const fn units_per_em(&self) -> u16 {
        self.units_per_em
    }

    /// Returns total glyph count declared in `maxp`.
    pub const fn glyph_count(&self) -> u16 {
        self.num_glyphs
    }

    /// Returns scaled baseline ascent in pixels for `px_size`.
    pub fn scaled_ascent(&self, px_size: u32) -> i32 {
        scale_unit_round(i32::from(self.ascent), px_size, self.units_per_em)
    }

    /// Returns scaled line height in pixels for `px_size`.
    pub fn line_height(&self, px_size: u32) -> u32 {
        let span = i32::from(self.ascent) - i32::from(self.descent);
        scale_unit_round(span.max(1), px_size, self.units_per_em).max(1) as u32
    }

    /// Returns the number of parsed horizontal `kern` format-0 pairs.
    pub const fn kern_pair_count(&self) -> u16 {
        match self.kern_pairs {
            Some((_, count)) => count,
            None => 0,
        }
    }

    /// Looks up the horizontal kerning adjustment in font design units for `(left_gid, right_gid)`.
    pub fn kerning(&self, left_gid: u16, right_gid: u16) -> i16 {
        let Some((range, count)) = self.kern_pairs else {
            return 0;
        };
        let target = (u32::from(left_gid) << 16) | u32::from(right_gid);
        let mut lo = 0usize;
        let mut hi = usize::from(count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let off = range.offset + mid * 6;
            let Ok(key) = read_u32(self.data, off) else {
                return 0;
            };
            match key.cmp(&target) {
                core::cmp::Ordering::Equal => {
                    return read_i16(self.data, off + 4).unwrap_or(0);
                }
                core::cmp::Ordering::Less => lo = mid + 1,
                core::cmp::Ordering::Greater => hi = mid,
            }
        }
        0
    }

    /// Returns horizontal kerning in rounded pixels for `(left_gid, right_gid)` at `px_size`.
    pub fn scaled_kerning(&self, left_gid: u16, right_gid: u16, px_size: u32) -> i32 {
        let k = self.kerning(left_gid, right_gid);
        if k == 0 {
            return 0;
        }
        scale_unit_round(i32::from(k), px_size, self.units_per_em)
    }

    /// Returns horizontal kerning in `26.6` (`Q6`) fixed-point pixels for `(left_gid, right_gid)`
    /// at `px_size`.
    pub fn scaled_kerning_q6(&self, left_gid: u16, right_gid: u16, px_size: u32) -> i32 {
        let k = self.kerning(left_gid, right_gid);
        if k == 0 {
            return 0;
        }
        let px_size = px_size.clamp(MIN_PX_SIZE, MAX_PX_SIZE);
        scale_unit_q6_round(i32::from(k), px_size, self.units_per_em)
    }

    /// Returns rounded horizontal advance width in pixels for `gid` at `px_size`.
    pub fn advance_px(&self, gid: u16, px_size: u32) -> i32 {
        let px_size = px_size.clamp(MIN_PX_SIZE, MAX_PX_SIZE);
        scale_unit_round(
            i32::from(self.advance_width(gid)),
            px_size,
            self.units_per_em,
        )
        .max(1)
    }

    /// Returns unrounded horizontal advance width in `26.6` (`Q6`) fixed-point pixels for `gid`
    /// at `px_size`.
    pub fn advance_q6(&self, gid: u16, px_size: u32) -> i32 {
        let px_size = px_size.clamp(MIN_PX_SIZE, MAX_PX_SIZE);
        let adv = i32::from(self.advance_width(gid));
        if adv == 0 {
            return 0;
        }
        scale_unit_q6_round(adv, px_size, self.units_per_em).max(1)
    }

    /// Measures `(width, height)` in pixels for single-line UTF-8 `text` at `px_size`.
    pub fn measure_text(&self, px_size: u32, text: &str) -> (u32, u32) {
        let px_size = px_size.clamp(MIN_PX_SIZE, MAX_PX_SIZE);
        let mut pen_x = 0i32;
        let mut prev_gid: Option<u16> = None;
        for ch in text.chars() {
            if matches!(ch, '\r' | '\n' | '\0') {
                continue;
            }
            let gid = self.glyph_id(ch);
            if gid == 0 && ch != ' ' {
                prev_gid = None;
                let scale = (px_size / GLYPH_HEIGHT).clamp(1, 3);
                pen_x = pen_x.saturating_add((crate::font::GLYPH_WIDTH * scale) as i32);
                continue;
            }
            if let Some(prev) = prev_gid {
                pen_x = pen_x.saturating_add(self.scaled_kerning(prev, gid, px_size));
            }
            pen_x = pen_x.saturating_add(self.advance_px(gid, px_size));
            prev_gid = Some(gid);
        }
        (pen_x.max(0) as u32, self.line_height(px_size))
    }

    /// Maps a Unicode scalar `ch` via `cmap` format 4 to a glyph ID (`0` if missing).
    pub fn glyph_id(&self, ch: char) -> u16 {
        let code = ch as u32;
        if code > 0xFFFF {
            return 0;
        }
        let cp = code as u16;
        let base = self.cmap_subtable.offset;
        let Ok(seg_count_x2) = read_u16(self.data, base + 6) else {
            return 0;
        };
        let seg_count = usize::from(seg_count_x2 / 2);
        let end_codes = base + 14;
        let start_codes = end_codes + seg_count * 2 + 2;
        let id_deltas = start_codes + seg_count * 2;
        let id_range_offsets = id_deltas + seg_count * 2;

        for seg in 0..seg_count {
            let Ok(end) = read_u16(self.data, end_codes + seg * 2) else {
                return 0;
            };
            if cp > end {
                continue;
            }
            let Ok(start) = read_u16(self.data, start_codes + seg * 2) else {
                return 0;
            };
            if cp < start {
                return 0;
            }
            let Ok(delta) = read_i16(self.data, id_deltas + seg * 2) else {
                return 0;
            };
            let range_off_pos = id_range_offsets + seg * 2;
            let Ok(range_off) = read_u16(self.data, range_off_pos) else {
                return 0;
            };
            if range_off == 0 {
                return cp.wrapping_add_signed(delta);
            }
            let glyph_idx_pos =
                range_off_pos + usize::from(range_off) + usize::from(cp - start) * 2;
            let Ok(gid) = read_u16(self.data, glyph_idx_pos) else {
                return 0;
            };
            return if gid == 0 {
                0
            } else {
                gid.wrapping_add_signed(delta)
            };
        }
        0
    }

    fn advance_width(&self, gid: u16) -> u16 {
        if self.num_hmetrics == 0 {
            return self.units_per_em / 2;
        }
        let idx = usize::from(gid.min(self.num_hmetrics - 1));
        read_u16(self.data, self.hmtx.offset + idx * 4).unwrap_or(self.units_per_em / 2)
    }

    fn glyph_byte_range(&self, gid: u16) -> Option<(usize, usize)> {
        if gid >= self.num_glyphs {
            return None;
        }
        let (start, end) = if self.index_to_loc_format == 0 {
            let off = self.loca.offset + usize::from(gid) * 2;
            let s = usize::from(read_u16(self.data, off).ok()?) * 2;
            let e = usize::from(read_u16(self.data, off + 2).ok()?) * 2;
            (s, e)
        } else {
            let off = self.loca.offset + usize::from(gid) * 4;
            let s = read_u32(self.data, off).ok()? as usize;
            let e = read_u32(self.data, off + 4).ok()? as usize;
            (s, e)
        };
        if end < start || end > self.glyf.length {
            return None;
        }
        Some((self.glyf.offset + start, end - start))
    }

    fn collect_glyph_contours(
        &self,
        gid: u16,
        depth: u8,
        out: &mut Vec<Vec<OutlinePoint>>,
    ) -> Option<()> {
        if depth > MAX_COMPOSITE_DEPTH {
            return None;
        }
        let (g_off, g_len) = self.glyph_byte_range(gid)?;
        if g_len == 0 {
            return Some(());
        }
        if g_len < 10 {
            return None;
        }
        let num_contours = read_i16(self.data, g_off).ok()?;
        if num_contours > 0 {
            let n = num_contours as usize;
            if n > MAX_CONTOURS || out.len() + n > MAX_CONTOURS {
                return None;
            }
            let parsed = parse_simple_glyph(self.data, g_off, g_len, n)?;
            out.extend(parsed);
            return Some(());
        }
        if num_contours == 0 {
            return Some(());
        }

        // Composite glyph (`num_contours < 0`): iterate component records with affine transforms.
        let end = g_off + g_len;
        let mut pos = g_off + 10;
        for _ in 0..32 {
            if pos + 4 > end {
                return None;
            }
            let flags = read_u16(self.data, pos).ok()?;
            let child_gid = read_u16(self.data, pos + 2).ok()?;
            pos += 4;

            let (arg1, arg2): (i32, i32) = if (flags & COMP_ARG_1_AND_2_ARE_WORDS) != 0 {
                if pos + 4 > end {
                    return None;
                }
                let a1 = i32::from(read_i16(self.data, pos).ok()?);
                let a2 = i32::from(read_i16(self.data, pos + 2).ok()?);
                pos += 4;
                (a1, a2)
            } else {
                if pos + 2 > end {
                    return None;
                }
                let a1 = i32::from(self.data[pos] as i8);
                let a2 = i32::from(self.data[pos + 1] as i8);
                pos += 2;
                (a1, a2)
            };

            let (dx, dy) = if (flags & COMP_ARGS_ARE_XY_VALUES) != 0 {
                (arg1, arg2)
            } else {
                (0, 0)
            };

            // 2.14 fixed-point affine matrix (16384 == 1.0).
            let (m00, m01, m10, m11): (i32, i32, i32, i32) = if (flags & COMP_WE_HAVE_A_SCALE) != 0
            {
                if pos + 2 > end {
                    return None;
                }
                let s = i32::from(read_i16(self.data, pos).ok()?);
                pos += 2;
                (s, 0, 0, s)
            } else if (flags & COMP_WE_HAVE_AN_X_AND_Y_SCALE) != 0 {
                if pos + 4 > end {
                    return None;
                }
                let sx = i32::from(read_i16(self.data, pos).ok()?);
                let sy = i32::from(read_i16(self.data, pos + 2).ok()?);
                pos += 4;
                (sx, 0, 0, sy)
            } else if (flags & COMP_WE_HAVE_A_TWO_BY_TWO) != 0 {
                if pos + 8 > end {
                    return None;
                }
                let a = i32::from(read_i16(self.data, pos).ok()?);
                let b = i32::from(read_i16(self.data, pos + 2).ok()?);
                let c = i32::from(read_i16(self.data, pos + 4).ok()?);
                let d = i32::from(read_i16(self.data, pos + 6).ok()?);
                pos += 8;
                (a, b, c, d)
            } else {
                (16_384, 0, 0, 16_384)
            };

            let mut child_contours = Vec::new();
            self.collect_glyph_contours(child_gid, depth + 1, &mut child_contours)?;
            let is_identity = m00 == 16_384 && m01 == 0 && m10 == 0 && m11 == 16_384;
            for contour in &mut child_contours {
                for pt in contour.iter_mut() {
                    if is_identity {
                        pt.x = pt.x.saturating_add(dx);
                        pt.y = pt.y.saturating_add(dy);
                    } else {
                        let ox = i64::from(pt.x);
                        let oy = i64::from(pt.y);
                        let nx = ((ox * i64::from(m00) + oy * i64::from(m10)) >> 14) as i32;
                        let ny = ((ox * i64::from(m01) + oy * i64::from(m11)) >> 14) as i32;
                        pt.x = nx.saturating_add(dx);
                        pt.y = ny.saturating_add(dy);
                    }
                }
            }
            if out.len() + child_contours.len() > MAX_CONTOURS {
                return None;
            }
            out.extend(child_contours);

            if (flags & COMP_MORE_COMPONENTS) == 0 {
                break;
            }
        }
        Some(())
    }

    /// Rasterizes glyph `gid` at `px_size` using scanline analytic trapezoidal area coverage
    /// with exact non-zero winding, supporting both simple and recursive composite (`glyf`)
    /// outlines.
    pub fn rasterize(&self, gid: u16, px_size: u32) -> Option<RasterizedGlyph> {
        let px_size = px_size.clamp(MIN_PX_SIZE, MAX_PX_SIZE);
        let advance = self.advance_px(gid, px_size);
        let mut contours = Vec::new();
        self.collect_glyph_contours(gid, 0, &mut contours)?;
        Some(crate::ttf_raster::rasterize_contours(
            &contours,
            px_size,
            self.units_per_em,
            advance,
        ))
    }
}

/// Renders UTF-8 `text` using a parsed [`TtfFont`] at `px_size` onto `surface`,
/// falling back cleanly to [`draw_text_aa`] for any codepoint absent from the TTF `cmap`.
#[allow(clippy::too_many_arguments)]
pub fn draw_ttf_text(
    surface: &mut Surface,
    font: &TtfFont<'_>,
    px_size: u32,
    x: i32,
    y: i32,
    color: Color,
    text: &str,
    clip: Option<Rect>,
) -> u32 {
    let baseline_y = y.saturating_add(font.scaled_ascent(px_size));
    let mut pen_x = x;
    let mut prev_gid: Option<u16> = None;
    let mut drawn = 0u32;
    let mut single = [0u8; 4];

    for ch in text.chars() {
        let gid = font.glyph_id(ch);
        if gid == 0 && ch != ' ' {
            prev_gid = None;
            let s = ch.encode_utf8(&mut single);
            let fallback_y = baseline_y.saturating_sub(GLYPH_HEIGHT as i32 - 3);
            let _ = draw_text_aa(surface, pen_x, fallback_y, color, s, 1, clip);
            pen_x = pen_x.saturating_add(8);
            drawn += 1;
            continue;
        }
        if let Some(prev) = prev_gid {
            pen_x = pen_x.saturating_add(font.scaled_kerning(prev, gid, px_size));
        }
        let Some(glyph) = font.rasterize(gid, px_size) else {
            prev_gid = None;
            pen_x = pen_x.saturating_add((px_size / 2).max(4) as i32);
            continue;
        };
        blit_alpha_glyph(surface, pen_x, baseline_y, &glyph, color, clip);
        pen_x = pen_x.saturating_add(glyph.advance);
        prev_gid = Some(gid);
        drawn += 1;
    }
    drawn
}

/// Builds a compact, standards-compliant SFNT TrueType font binary containing real
/// quadratic-outline vector glyphs (`' '`, `'A'`, `'I'`, `'O'`, `'R'`, `'S'`, `'T'`, `'U'`,
/// `'C'`, `'0'..'9'`) for live Ring-3 vector typography & unit verification.
pub fn build_demo_sfnt_font() -> Vec<u8> {
    const UPEM: u16 = 1000;
    // Map ASCII characters into contiguous glyph IDs 1..=10 (gid 0 = .notdef box).
    type OutlineGlyph = (u16, Vec<Vec<(i16, i16, bool)>>);
    let mappings: &[OutlineGlyph] = &[
        (
            b' ' as u16,
            Vec::new(), // empty glyph
        ),
        (
            b'A' as u16,
            vec![
                vec![
                    (100, 0, true),
                    (350, 750, true),
                    (450, 750, true),
                    (700, 0, true),
                    (580, 0, true),
                    (400, 560, true),
                    (220, 0, true),
                ],
                vec![
                    (240, 220, true),
                    (560, 220, true),
                    (560, 310, true),
                    (240, 310, true),
                ],
            ],
        ),
        (
            b'I' as u16,
            vec![vec![
                (260, 0, true),
                (260, 750, true),
                (400, 750, true),
                (400, 0, true),
            ]],
        ),
        (
            b'O' as u16,
            vec![
                // Outer circle approximated with 8 quadratic Bézier points
                vec![
                    (400, 760, true),
                    (720, 760, false),
                    (720, 380, true),
                    (720, 0, false),
                    (400, 0, true),
                    (80, 0, false),
                    (80, 380, true),
                    (80, 760, false),
                ],
                // Inner counter-clockwise hole
                vec![
                    (400, 620, true),
                    (200, 620, false),
                    (200, 380, true),
                    (200, 140, false),
                    (400, 140, true),
                    (600, 140, false),
                    (600, 380, true),
                    (600, 620, false),
                ],
            ],
        ),
        (
            b'R' as u16,
            vec![vec![
                (120, 0, true),
                (120, 750, true),
                (560, 750, true),
                (640, 550, false),
                (540, 380, true),
                (680, 0, true),
                (540, 0, true),
                (400, 340, true),
                (260, 340, true),
                (260, 0, true),
            ]],
        ),
        (
            b'S' as u16,
            vec![vec![
                (120, 140, true),
                (120, 0, true),
                (640, 0, true),
                (640, 440, true),
                (260, 440, true),
                (260, 610, true),
                (640, 610, true),
                (640, 750, true),
                (120, 750, true),
                (120, 310, true),
                (500, 310, true),
                (500, 140, true),
            ]],
        ),
        (
            b'T' as u16,
            vec![vec![
                (80, 620, true),
                (80, 750, true),
                (680, 750, true),
                (680, 620, true),
                (450, 620, true),
                (450, 0, true),
                (310, 0, true),
                (310, 620, true),
            ]],
        ),
        (
            b'U' as u16,
            vec![vec![
                (120, 750, true),
                (260, 750, true),
                (260, 160, true),
                (540, 160, true),
                (540, 750, true),
                (680, 750, true),
                (680, 0, true),
                (120, 0, true),
            ]],
        ),
    ];

    let num_glyphs = (mappings.len() + 1) as u16;
    let mut glyf = Vec::new();
    let mut loca_offsets: Vec<u32> = Vec::with_capacity(usize::from(num_glyphs) + 1);

    // gid 0: empty .notdef
    loca_offsets.push(0);
    // gids 1..=mappings.len()
    for (_, contours) in mappings {
        loca_offsets.push(glyf.len() as u32);
        encode_simple_glyph(&mut glyf, contours);
        while !glyf.len().is_multiple_of(4) {
            glyf.push(0);
        }
    }
    loca_offsets.push(glyf.len() as u32);

    // loca (format 1: 32-bit offsets)
    let mut loca = Vec::with_capacity(loca_offsets.len() * 4);
    for off in &loca_offsets {
        loca.extend_from_slice(&off.to_be_bytes());
    }

    // head (54 bytes)
    let mut head = vec![0u8; 54];
    head[0..4].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    head[12..16].copy_from_slice(&0x5F0F_3CF5u32.to_be_bytes()); // magicNumber
    head[18..20].copy_from_slice(&UPEM.to_be_bytes());
    head[40..42].copy_from_slice(&800i16.to_be_bytes());
    head[42..44].copy_from_slice(&800i16.to_be_bytes());
    head[50..52].copy_from_slice(&1i16.to_be_bytes()); // indexToLocFormat = long (32-bit)

    // hhea (36 bytes)
    let mut hhea = vec![0u8; 36];
    hhea[0..4].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    hhea[4..6].copy_from_slice(&800i16.to_be_bytes()); // ascent
    hhea[6..8].copy_from_slice(&(-200i16).to_be_bytes()); // descent
    hhea[34..36].copy_from_slice(&num_glyphs.to_be_bytes());

    // maxp (6 bytes)
    let mut maxp = vec![0u8; 6];
    maxp[0..4].copy_from_slice(&0x0000_5000u32.to_be_bytes());
    maxp[4..6].copy_from_slice(&num_glyphs.to_be_bytes());

    // hmtx (4 bytes per glyph: advanceWidth=760, lsb=0)
    let mut hmtx = Vec::with_capacity(usize::from(num_glyphs) * 4);
    for idx in 0..num_glyphs {
        let adv: u16 = if idx == 1 { 420 } else { 760 };
        hmtx.extend_from_slice(&adv.to_be_bytes());
        hmtx.extend_from_slice(&0i16.to_be_bytes());
    }

    // cmap format 4 subtable (Unicode BMP platform 3, encoding 1)
    let mut sorted_codes: Vec<(u16, u16)> = mappings
        .iter()
        .enumerate()
        .map(|(i, (cp, _))| (*cp, (i + 1) as u16))
        .collect();
    sorted_codes.sort_by_key(|(cp, _)| *cp);
    let seg_count = (sorted_codes.len() + 1) as u16;
    let mut sub = Vec::new();
    sub.extend_from_slice(&4u16.to_be_bytes()); // format = 4
    let sub_len = 14 + usize::from(seg_count) * 8 + 2;
    sub.extend_from_slice(&(sub_len as u16).to_be_bytes());
    sub.extend_from_slice(&0u16.to_be_bytes()); // language
    sub.extend_from_slice(&(seg_count * 2).to_be_bytes());
    sub.extend_from_slice(&0u16.to_be_bytes()); // searchRange
    sub.extend_from_slice(&0u16.to_be_bytes()); // entrySelector
    sub.extend_from_slice(&0u16.to_be_bytes()); // rangeShift
    // endCodes
    for (cp, _) in &sorted_codes {
        sub.extend_from_slice(&cp.to_be_bytes());
    }
    sub.extend_from_slice(&0xFFFFu16.to_be_bytes());
    sub.extend_from_slice(&0u16.to_be_bytes()); // reservedPad
    // startCodes
    for (cp, _) in &sorted_codes {
        sub.extend_from_slice(&cp.to_be_bytes());
    }
    sub.extend_from_slice(&0xFFFFu16.to_be_bytes());
    // idDeltas
    for (cp, gid) in &sorted_codes {
        let delta = gid.wrapping_sub(*cp) as i16;
        sub.extend_from_slice(&delta.to_be_bytes());
    }
    sub.extend_from_slice(&1i16.to_be_bytes());
    // idRangeOffsets (all 0)
    for _ in 0..seg_count {
        sub.extend_from_slice(&0u16.to_be_bytes());
    }

    let mut cmap = Vec::new();
    cmap.extend_from_slice(&0u16.to_be_bytes()); // version
    cmap.extend_from_slice(&1u16.to_be_bytes()); // numTables
    cmap.extend_from_slice(&3u16.to_be_bytes()); // platformID = Windows
    cmap.extend_from_slice(&1u16.to_be_bytes()); // encodingID = Unicode BMP
    cmap.extend_from_slice(&12u32.to_be_bytes()); // offset
    cmap.extend_from_slice(&sub);

    let tables: [(&[u8; 4], Vec<u8>); 7] = [
        (b"cmap", cmap),
        (b"glyf", glyf),
        (b"head", head),
        (b"hhea", hhea),
        (b"hmtx", hmtx),
        (b"loca", loca),
        (b"maxp", maxp),
    ];

    let num_tables = tables.len() as u16;
    let mut out = Vec::new();
    out.extend_from_slice(&SFNT_SCALER_TRUETYPE.to_be_bytes());
    out.extend_from_slice(&num_tables.to_be_bytes());
    out.extend_from_slice(&64u16.to_be_bytes());
    out.extend_from_slice(&2u16.to_be_bytes());
    out.extend_from_slice(&48u16.to_be_bytes());

    let mut cur_offset = 12 + tables.len() * 16;
    for (tag, bytes) in &tables {
        out.extend_from_slice(*tag);
        out.extend_from_slice(&0u32.to_be_bytes()); // checksum
        out.extend_from_slice(&(cur_offset as u32).to_be_bytes());
        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        cur_offset += (bytes.len() + 3) & !3;
    }
    for (_, bytes) in &tables {
        out.extend_from_slice(bytes);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }
    out
}

fn encode_simple_glyph(out: &mut Vec<u8>, contours: &[Vec<(i16, i16, bool)>]) {
    if contours.is_empty() {
        return;
    }
    let (mut xmin, mut ymin, mut xmax, mut ymax) = (i16::MAX, i16::MAX, i16::MIN, i16::MIN);
    for c in contours {
        for &(x, y, _) in c {
            xmin = xmin.min(x);
            ymin = ymin.min(y);
            xmax = xmax.max(x);
            ymax = ymax.max(y);
        }
    }
    out.extend_from_slice(&(contours.len() as i16).to_be_bytes());
    out.extend_from_slice(&xmin.to_be_bytes());
    out.extend_from_slice(&ymin.to_be_bytes());
    out.extend_from_slice(&xmax.to_be_bytes());
    out.extend_from_slice(&ymax.to_be_bytes());

    let mut total = 0u16;
    for c in contours {
        total += c.len() as u16;
        out.extend_from_slice(&(total - 1).to_be_bytes());
    }
    out.extend_from_slice(&0u16.to_be_bytes()); // instructionLength = 0

    // Flags (1 byte per point: bit 0 = on-curve; 16-bit signed deltas).
    for c in contours {
        for &(_, _, on_curve) in c {
            out.push(u8::from(on_curve));
        }
    }
    let mut prev_x = 0i16;
    for c in contours {
        for &(x, _, _) in c {
            out.extend_from_slice(&x.wrapping_sub(prev_x).to_be_bytes());
            prev_x = x;
        }
    }
    let mut prev_y = 0i16;
    for c in contours {
        for &(_, y, _) in c {
            out.extend_from_slice(&y.wrapping_sub(prev_y).to_be_bytes());
            prev_y = y;
        }
    }
}

fn parse_simple_glyph(
    data: &[u8],
    g_off: usize,
    g_len: usize,
    num_contours: usize,
) -> Option<Vec<Vec<OutlinePoint>>> {
    let end = g_off + g_len;
    let mut pos = g_off + 10;
    let mut end_pts = Vec::with_capacity(num_contours);
    for _ in 0..num_contours {
        if pos + 2 > end {
            return None;
        }
        end_pts.push(usize::from(read_u16(data, pos).ok()?));
        pos += 2;
    }
    let num_points = end_pts.last().copied()?.checked_add(1)?;
    if num_points > MAX_POINTS || pos + 2 > end {
        return None;
    }
    let instr_len = usize::from(read_u16(data, pos).ok()?);
    pos = pos.checked_add(2)?.checked_add(instr_len)?;
    if pos > end {
        return None;
    }

    let mut flags = Vec::with_capacity(num_points);
    while flags.len() < num_points {
        if pos >= end {
            return None;
        }
        let flag = data[pos];
        pos += 1;
        flags.push(flag);
        if (flag & 0x08) != 0 {
            if pos >= end {
                return None;
            }
            let repeat = usize::from(data[pos]);
            pos += 1;
            if flags.len() + repeat > num_points {
                return None;
            }
            for _ in 0..repeat {
                flags.push(flag);
            }
        }
    }

    let mut xs = Vec::with_capacity(num_points);
    let mut cur_x = 0i32;
    for &f in &flags {
        let short = (f & 0x02) != 0;
        let same_or_pos = (f & 0x10) != 0;
        let dx = if short {
            if pos >= end {
                return None;
            }
            let v = i32::from(data[pos]);
            pos += 1;
            if same_or_pos { v } else { -v }
        } else if same_or_pos {
            0
        } else {
            if pos + 2 > end {
                return None;
            }
            let v = i32::from(read_i16(data, pos).ok()?);
            pos += 2;
            v
        };
        cur_x += dx;
        xs.push(cur_x);
    }

    let mut ys = Vec::with_capacity(num_points);
    let mut cur_y = 0i32;
    for &f in &flags {
        let short = (f & 0x04) != 0;
        let same_or_pos = (f & 0x20) != 0;
        let dy = if short {
            if pos >= end {
                return None;
            }
            let v = i32::from(data[pos]);
            pos += 1;
            if same_or_pos { v } else { -v }
        } else if same_or_pos {
            0
        } else {
            if pos + 2 > end {
                return None;
            }
            let v = i32::from(read_i16(data, pos).ok()?);
            pos += 2;
            v
        };
        cur_y += dy;
        ys.push(cur_y);
    }

    let mut contours = Vec::with_capacity(num_contours);
    let mut start = 0usize;
    for end_pt in end_pts {
        if end_pt < start || end_pt >= num_points {
            return None;
        }
        let mut contour = Vec::with_capacity(end_pt - start + 1);
        for i in start..=end_pt {
            contour.push(OutlinePoint {
                x: xs[i],
                y: ys[i],
                on_curve: (flags[i] & 0x01) != 0,
            });
        }
        contours.push(contour);
        start = end_pt + 1;
    }
    Some(contours)
}

fn find_cmap_format4(data: &[u8], cmap: TableRange) -> Result<TableRange, TtfError> {
    let num_sub = usize::from(read_u16(data, cmap.offset + 2)?);
    if cmap.length < 4 + num_sub * 8 {
        return Err(TtfError::Truncated);
    }
    for i in 0..num_sub {
        let rec = cmap.offset + 4 + i * 8;
        let sub_off = read_u32(data, rec + 4)? as usize;
        let abs = cmap
            .offset
            .checked_add(sub_off)
            .ok_or(TtfError::Truncated)?;
        if abs + 14 > cmap.offset + cmap.length {
            continue;
        }
        let fmt = read_u16(data, abs)?;
        if fmt == 4 {
            let len = usize::from(read_u16(data, abs + 2)?);
            if abs + len <= data.len() {
                return Ok(TableRange {
                    offset: abs,
                    length: len,
                });
            }
        }
    }
    Err(TtfError::UnsupportedFormat)
}

fn find_kern_format0(data: &[u8], kern: TableRange) -> Option<(TableRange, u16)> {
    if kern.length < 12 {
        return None;
    }
    let version = read_u16(data, kern.offset).ok()?;
    if version != 0 {
        return None;
    }
    let n_tables = usize::from(read_u16(data, kern.offset + 2).ok()?);
    let end = kern.offset + kern.length;
    let mut pos = kern.offset + 4;
    for _ in 0..n_tables {
        if pos + 6 > end {
            break;
        }
        let _sub_ver = read_u16(data, pos).ok()?;
        let sub_len = usize::from(read_u16(data, pos + 2).ok()?);
        let coverage = read_u16(data, pos + 4).ok()?;
        let fmt = coverage >> 8;
        let is_horizontal = (coverage & 0x01) != 0;
        if fmt == 0 && is_horizontal && pos + 14 <= end {
            let n_pairs = read_u16(data, pos + 6).ok()?;
            let pairs_off = pos + 14;
            let pairs_len = usize::from(n_pairs).checked_mul(6)?;
            if pairs_off.checked_add(pairs_len)? <= end {
                return Some((
                    TableRange {
                        offset: pairs_off,
                        length: pairs_len,
                    },
                    n_pairs,
                ));
            }
        }
        if sub_len < 6 {
            break;
        }
        pos = pos.checked_add(sub_len)?;
    }
    None
}

fn scale_unit_round(value: i32, px_size: u32, units_per_em: u16) -> i32 {
    let num = i64::from(value) * i64::from(px_size);
    let den = i64::from(units_per_em);
    if num >= 0 {
        ((num + den / 2) / den) as i32
    } else {
        ((num - den / 2) / den) as i32
    }
}

fn scale_unit_q6_round(value: i32, px_size: u32, units_per_em: u16) -> i32 {
    let num = i64::from(value) * i64::from(px_size) * 64;
    let den = i64::from(units_per_em);
    if num >= 0 {
        ((num + den / 2) / den) as i32
    } else {
        ((num - den / 2) / den) as i32
    }
}

fn read_u16(data: &[u8], off: usize) -> Result<u16, TtfError> {
    let s = data.get(off..off + 2).ok_or(TtfError::Truncated)?;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}

fn read_i16(data: &[u8], off: usize) -> Result<i16, TtfError> {
    let s = data.get(off..off + 2).ok_or(TtfError::Truncated)?;
    Ok(i16::from_be_bytes([s[0], s[1]]))
}

fn read_u32(data: &[u8], off: usize) -> Result<u32, TtfError> {
    let s = data.get(off..off + 4).ok_or(TtfError::Truncated)?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}
