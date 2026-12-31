// SPDX-License-Identifier: Apache-2.0
//! Bounded LRU anti-aliased TrueType glyph atlas cache and unified system-wide
//! [`TypographyEngine`] for RusticOS (`M51` / Desktop v6).
//!
//! Renders multi-weight proportional Sans (`Inter 4.1`: Regular, Medium, SemiBold, Bold
//! with `Q6` subpixel kerning & advance accumulation) and fixed-cell Monospace
//! (`JetBrainsMonoNL`: Regular, Bold) TrueType glyphs into an LRU-evicting alpha-coverage
//! cache, falling back to synthetic dilation only when a caller omits weight fonts and to
//! [`crate::font`] for scripts not covered by the bundled SFNT subsets (such as CJK).

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::color::Color;
use crate::font::{GLYPH_HEIGHT, GLYPH_WIDTH, TextStats, draw_text, draw_text_aa};
use crate::surface::{Rect, Surface};
use crate::ttf::{MAX_PX_SIZE, MIN_PX_SIZE, RasterizedGlyph, TtfFont, blit_alpha_glyph};

/// Default proportional UI font pixel size (`ascent ≈ 12px`, `line_height ≈ 15px`).
pub const DEFAULT_UI_FONT_PX: u32 = 13;
/// Default monospace code/terminal font pixel size (`advance = 8px` exact for `rustic-mono.ttf`).
pub const DEFAULT_MONO_FONT_PX: u32 = 13;
/// Default bounded LRU glyph atlas capacity (entries across `(family, weight, gid, px_size)`).
pub const DEFAULT_ATLAS_CAPACITY: usize = 2048;

/// Bundled subsetted proportional Regular TrueType font (`Inter 4.1`, OFL-1.1).
#[cfg(feature = "bundled-fonts")]
pub static BUNDLED_SANS_TTF: &[u8] = include_bytes!("../assets/rustic-sans.ttf");

/// Bundled subsetted proportional Medium TrueType font (`Inter 4.1`, OFL-1.1).
#[cfg(feature = "bundled-fonts")]
pub static BUNDLED_SANS_MEDIUM_TTF: &[u8] = include_bytes!("../assets/rustic-sans-medium.ttf");

/// Bundled subsetted proportional SemiBold TrueType font (`Inter 4.1`, OFL-1.1).
#[cfg(feature = "bundled-fonts")]
pub static BUNDLED_SANS_SEMIBOLD_TTF: &[u8] = include_bytes!("../assets/rustic-sans-semibold.ttf");

/// Bundled subsetted proportional Bold TrueType font (`Inter 4.1`, OFL-1.1).
#[cfg(feature = "bundled-fonts")]
pub static BUNDLED_SANS_BOLD_TTF: &[u8] = include_bytes!("../assets/rustic-sans-bold.ttf");

/// Bundled subsetted monospace Regular TrueType font (`JetBrainsMonoNL`, Apache-2.0).
#[cfg(feature = "bundled-fonts")]
pub static BUNDLED_MONO_TTF: &[u8] = include_bytes!("../assets/rustic-mono.ttf");

/// Bundled subsetted monospace Bold TrueType font (`JetBrainsMonoNL`, Apache-2.0).
#[cfg(feature = "bundled-fonts")]
pub static BUNDLED_MONO_BOLD_TTF: &[u8] = include_bytes!("../assets/rustic-mono-bold.ttf");

/// Typography family selector for system-wide compositor and scene text rendering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FontFamily {
    /// Proportional TrueType Sans with horizontal kerning (desktop chrome, semantic widgets, UI apps).
    Sans,
    /// Fixed-width TrueType Monospace (terminal cells, code editor buffers, tabular output).
    Mono,
}

/// Typographic weight selector for [`GlyphAtlas`] and [`TypographyEngine`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FontWeight {
    #[default]
    Regular,
    Medium,
    SemiBold,
    Bold,
}

/// Lookup key for a single rasterized glyph in [`GlyphAtlas`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct AtlasKey {
    family: FontFamily,
    weight: FontWeight,
    gid: u16,
    px_size: u16,
}

#[derive(Clone, Debug)]
struct AtlasEntry {
    key: AtlasKey,
    last_used: u64,
    glyph: RasterizedGlyph,
}

/// Live telemetry counters for [`GlyphAtlas`] / [`TypographyEngine`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AtlasStats {
    pub ttf_enabled: bool,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub entries: usize,
    pub capacity: usize,
}

/// Bounded LRU cache of pre-rasterized anti-aliased [`RasterizedGlyph`] bitmaps.
#[derive(Clone, Debug)]
pub struct GlyphAtlas {
    capacity: usize,
    tick: u64,
    hits: u64,
    misses: u64,
    evictions: u64,
    entries: Vec<AtlasEntry>,
    index: BTreeMap<AtlasKey, usize>,
}

impl GlyphAtlas {
    /// Creates an empty LRU glyph atlas with up to `capacity` cached glyphs (clamped to `>= 1`).
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            tick: 0,
            hits: 0,
            misses: 0,
            evictions: 0,
            entries: Vec::with_capacity(cap.min(64)),
            index: BTreeMap::new(),
        }
    }

    /// Returns cached entry count.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns whether the atlas currently stores zero entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns configured maximum glyph capacity.
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns cache hit counter.
    pub const fn hits(&self) -> u64 {
        self.hits
    }

    /// Returns cache miss counter.
    pub const fn misses(&self) -> u64 {
        self.misses
    }

    /// Returns LRU eviction counter.
    pub const fn evictions(&self) -> u64 {
        self.evictions
    }

    /// Clears all cached glyphs while preserving telemetry counters.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.index.clear();
    }

    /// Fetches a cached `Regular`-weight glyph or rasterizes and inserts it (evicting the
    /// least-recently-used entry when at capacity).
    pub fn get_or_rasterize(
        &mut self,
        family: FontFamily,
        font: &TtfFont<'_>,
        gid: u16,
        px_size: u32,
    ) -> Option<&RasterizedGlyph> {
        self.get_or_rasterize_with_mode(family, font, gid, px_size, FontWeight::Regular, false)
    }

    /// Fetches a cached glyph with synthetic `weight` or rasterizes, dilates, and inserts it
    /// (evicting the least-recently-used entry when at capacity).
    pub fn get_or_rasterize_weighted(
        &mut self,
        family: FontFamily,
        font: &TtfFont<'_>,
        gid: u16,
        px_size: u32,
        weight: FontWeight,
    ) -> Option<&RasterizedGlyph> {
        self.get_or_rasterize_with_mode(
            family,
            font,
            gid,
            px_size,
            weight,
            weight != FontWeight::Regular,
        )
    }

    /// Fetches a cached glyph for `(family, weight, gid, px_size)`. When `synthetic` is `false`,
    /// rasterizes `font` directly with zero morphological dilation (used when a real static
    /// weight font is loaded); when `synthetic` is `true`, applies [`apply_synthetic_weight`].
    pub fn get_or_rasterize_with_mode(
        &mut self,
        family: FontFamily,
        font: &TtfFont<'_>,
        gid: u16,
        px_size: u32,
        weight: FontWeight,
        synthetic: bool,
    ) -> Option<&RasterizedGlyph> {
        let clamped_px = px_size.clamp(MIN_PX_SIZE, MAX_PX_SIZE);
        let key = AtlasKey {
            family,
            weight,
            gid,
            px_size: clamped_px as u16,
        };
        if let Some(&slot) = self.index.get(&key) {
            self.tick = self.tick.saturating_add(1);
            self.hits = self.hits.saturating_add(1);
            self.entries[slot].last_used = self.tick;
            return Some(&self.entries[slot].glyph);
        }

        self.misses = self.misses.saturating_add(1);
        let raw_glyph = font.rasterize(gid, clamped_px)?;
        let glyph = if synthetic {
            apply_synthetic_weight(raw_glyph, family, weight)
        } else {
            raw_glyph
        };
        self.tick = self.tick.saturating_add(1);
        let now = self.tick;

        let slot = if self.entries.len() < self.capacity {
            let idx = self.entries.len();
            self.entries.push(AtlasEntry {
                key,
                last_used: now,
                glyph,
            });
            self.index.insert(key, idx);
            idx
        } else {
            let mut victim_idx = 0usize;
            let mut oldest = u64::MAX;
            for (idx, entry) in self.entries.iter().enumerate() {
                if entry.last_used < oldest {
                    oldest = entry.last_used;
                    victim_idx = idx;
                }
            }
            let old_key = self.entries[victim_idx].key;
            self.index.remove(&old_key);
            self.entries[victim_idx] = AtlasEntry {
                key,
                last_used: now,
                glyph,
            };
            self.index.insert(key, victim_idx);
            self.evictions = self.evictions.saturating_add(1);
            victim_idx
        };

        Some(&self.entries[slot].glyph)
    }
}

/// System-wide typography engine combining multi-weight proportional Sans (`Regular`, `Medium`,
/// `SemiBold`, `Bold`) & monospace (`Regular`, `Bold`) TrueType fonts, an LRU anti-aliased
/// [`GlyphAtlas`], `Q6` subpixel advance accumulation, and automatic Unicode bitmap fallback.
#[derive(Clone, Debug)]
pub struct TypographyEngine {
    sans: [Option<TtfFont<'static>>; 4],
    mono: [Option<TtfFont<'static>>; 2],
    atlas: GlyphAtlas,
}

impl Default for TypographyEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl TypographyEngine {
    /// Creates a [`TypographyEngine`] initialized with all bundled multi-weight TrueType fonts
    /// (when the `bundled-fonts` Cargo feature is enabled) and [`DEFAULT_ATLAS_CAPACITY`].
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_ATLAS_CAPACITY)
    }

    /// Creates a [`TypographyEngine`] with bundled fonts and custom LRU `capacity`.
    pub fn with_capacity(capacity: usize) -> Self {
        #[cfg(feature = "bundled-fonts")]
        {
            Self::from_static_font_families(
                [
                    Some(BUNDLED_SANS_TTF),
                    Some(BUNDLED_SANS_MEDIUM_TTF),
                    Some(BUNDLED_SANS_SEMIBOLD_TTF),
                    Some(BUNDLED_SANS_BOLD_TTF),
                ],
                [Some(BUNDLED_MONO_TTF), Some(BUNDLED_MONO_BOLD_TTF)],
                capacity,
            )
        }
        #[cfg(not(feature = "bundled-fonts"))]
        {
            Self::from_static_font_families([None; 4], [None; 2], capacity)
        }
    }

    /// Creates a [`TypographyEngine`] from caller-supplied Regular-weight SFNT byte slices
    /// (synthesizing non-Regular weights automatically via morphological dilation).
    pub fn from_static_fonts(
        sans_bytes: Option<&'static [u8]>,
        mono_bytes: Option<&'static [u8]>,
        capacity: usize,
    ) -> Self {
        Self::from_static_font_families(
            [sans_bytes, None, None, None],
            [mono_bytes, None],
            capacity,
        )
    }

    /// Creates a [`TypographyEngine`] from explicit multi-weight SFNT slices:
    /// `sans_weights = [Regular, Medium, SemiBold, Bold]` and `mono_weights = [Regular, Bold]`.
    pub fn from_static_font_families(
        sans_weights: [Option<&'static [u8]>; 4],
        mono_weights: [Option<&'static [u8]>; 2],
        capacity: usize,
    ) -> Self {
        let sans = [
            sans_weights[0].and_then(|b| TtfFont::parse(b).ok()),
            sans_weights[1].and_then(|b| TtfFont::parse(b).ok()),
            sans_weights[2].and_then(|b| TtfFont::parse(b).ok()),
            sans_weights[3].and_then(|b| TtfFont::parse(b).ok()),
        ];
        let mono = [
            mono_weights[0].and_then(|b| TtfFont::parse(b).ok()),
            mono_weights[1].and_then(|b| TtfFont::parse(b).ok()),
        ];
        Self {
            sans,
            mono,
            atlas: GlyphAtlas::new(capacity),
        }
    }

    /// Returns `true` when at least one TrueType font is active.
    pub const fn ttf_enabled(&self) -> bool {
        self.sans[0].is_some()
            || self.sans[1].is_some()
            || self.sans[2].is_some()
            || self.sans[3].is_some()
            || self.mono[0].is_some()
            || self.mono[1].is_some()
    }

    /// Borrows the parsed Regular [`TtfFont`] for `family`, if loaded.
    pub fn font(&self, family: FontFamily) -> Option<&TtfFont<'static>> {
        self.resolve_font(family, FontWeight::Regular)
            .map(|(f, _)| f)
    }

    /// Borrows the parsed [`TtfFont`] selected for `(family, weight)`, if loaded.
    pub fn font_weighted(
        &self,
        family: FontFamily,
        weight: FontWeight,
    ) -> Option<&TtfFont<'static>> {
        self.resolve_font(family, weight).map(|(f, _)| f)
    }

    /// Resolves `(font, use_synthetic_dilation)` for `(family, weight)`.
    ///
    /// When the real static weight font is loaded in its family slot, `use_synthetic_dilation`
    /// is `false` so rasterization uses authentic outlines with zero synthetic dilation.
    fn resolve_font(
        &self,
        family: FontFamily,
        weight: FontWeight,
    ) -> Option<(&TtfFont<'static>, bool)> {
        match family {
            FontFamily::Sans => {
                let idx = sans_weight_index(weight);
                if let Some(ref f) = self.sans[idx] {
                    return Some((f, false));
                }
                if let Some(ref f) = self.sans[0] {
                    return Some((f, weight != FontWeight::Regular));
                }
                self.resolve_mono_slot(weight)
            }
            FontFamily::Mono => {
                if let Some(hit) = self.resolve_mono_slot(weight) {
                    return Some(hit);
                }
                let idx = sans_weight_index(weight);
                if let Some(ref f) = self.sans[idx] {
                    return Some((f, false));
                }
                self.sans[0]
                    .as_ref()
                    .map(|f| (f, weight != FontWeight::Regular))
            }
        }
    }

    fn resolve_mono_slot(&self, weight: FontWeight) -> Option<(&TtfFont<'static>, bool)> {
        match weight {
            FontWeight::Regular => self.mono[0].as_ref().map(|f| (f, false)),
            FontWeight::Bold | FontWeight::SemiBold => {
                if let Some(ref f) = self.mono[1] {
                    Some((f, false))
                } else {
                    self.mono[0].as_ref().map(|f| (f, true))
                }
            }
            FontWeight::Medium => self.mono[0].as_ref().map(|f| (f, true)),
        }
    }

    /// Returns live glyph atlas telemetry snapshot.
    pub fn stats(&self) -> AtlasStats {
        AtlasStats {
            ttf_enabled: self.ttf_enabled(),
            hits: self.atlas.hits(),
            misses: self.atlas.misses(),
            evictions: self.atlas.evictions(),
            entries: self.atlas.len(),
            capacity: self.atlas.capacity(),
        }
    }

    /// Returns line height in pixels for `(family, px_size)`.
    pub fn line_height(&self, family: FontFamily, px_size: u32) -> u32 {
        match self.font(family) {
            Some(font) => font.line_height(px_size),
            None => GLYPH_HEIGHT.saturating_mul((px_size / GLYPH_HEIGHT).clamp(1, 3)),
        }
    }

    /// Measures `(width, height)` in pixels for single-line UTF-8 `text` in `(family, px_size)`
    /// using [`FontWeight::Regular`].
    pub fn measure_text(&self, family: FontFamily, px_size: u32, text: &str) -> (u32, u32) {
        self.measure_text_weighted(family, FontWeight::Regular, px_size, text)
    }

    /// Measures `(width, height)` in pixels for single-line UTF-8 `text` in
    /// `(family, weight, px_size)` using `Q6` (`26.6`) fixed-point advance and kerning
    /// accumulation for smooth proportional letter spacing.
    pub fn measure_text_weighted(
        &self,
        family: FontFamily,
        weight: FontWeight,
        px_size: u32,
        text: &str,
    ) -> (u32, u32) {
        let Some((font, use_synthetic)) = self.resolve_font(family, weight) else {
            let scale = (px_size / GLYPH_HEIGHT).clamp(1, 3);
            let count = text
                .chars()
                .filter(|&c| !matches!(c, '\r' | '\n' | '\0'))
                .count() as u32;
            return (count * GLYPH_WIDTH * scale, GLYPH_HEIGHT * scale);
        };
        let px_size = px_size.clamp(MIN_PX_SIZE, MAX_PX_SIZE);
        let apply_kern = family == FontFamily::Sans;
        let fallback_scale = fallback_scale_for_px(px_size);
        let extra_adv_q6 = if use_synthetic {
            i64::from(weight_advance_delta(family, weight)) << 6
        } else {
            0
        };
        let mut pen_x_q6 = 0i64;
        let mut prev_gid: Option<u16> = None;

        for ch in text.chars() {
            if matches!(ch, '\r' | '\n' | '\0') {
                continue;
            }
            let gid = font.glyph_id(ch);
            if gid == 0 && ch != ' ' {
                prev_gid = None;
                pen_x_q6 = pen_x_q6.saturating_add(i64::from(GLYPH_WIDTH * fallback_scale) << 6);
                continue;
            }
            if apply_kern && let Some(prev) = prev_gid {
                pen_x_q6 =
                    pen_x_q6.saturating_add(i64::from(font.scaled_kerning_q6(prev, gid, px_size)));
            }
            let adv_q6 = glyph_advance_q6(font, family, gid, px_size, ch, extra_adv_q6);
            pen_x_q6 = pen_x_q6.saturating_add(adv_q6);
            prev_gid = Some(gid);
        }
        (
            ((pen_x_q6 + 32) >> 6).max(0) as u32,
            font.line_height(px_size),
        )
    }

    /// Computes the visually centered top `y` coordinate for text of `(family, px_size)` inside
    /// a vertical box `[rect_y, rect_y + rect_h)` using true TTF scaled ascent and line height.
    pub fn vertical_center_y(
        &self,
        family: FontFamily,
        px_size: u32,
        rect_y: u32,
        rect_h: u32,
    ) -> u32 {
        let px_size = px_size.clamp(MIN_PX_SIZE, MAX_PX_SIZE);
        let Some(font) = self.font(family) else {
            let line_h = self.line_height(family, px_size);
            return rect_y.saturating_add(rect_h.saturating_sub(line_h) / 2);
        };
        let line_h = font.line_height(px_size);
        let ascent = font.scaled_ascent(px_size).max(1) as u32;
        let cap_h = (ascent * 3 + 2) / 4;
        let ink_mid = ascent.saturating_sub(cap_h / 2);
        let box_mid = line_h / 2;
        let visual_mid = (ink_mid + box_mid) / 2;
        let offset = (rect_h / 2).saturating_sub(visual_mid);
        let max_offset = rect_h.saturating_sub(line_h);
        rect_y.saturating_add(offset.min(max_offset))
    }

    /// Renders UTF-8 `text` in `(family, px_size)` using [`FontWeight::Regular`] and the LRU
    /// anti-aliased glyph atlas, falling back to the embedded multi-script rasterizer for
    /// uncovered codepoints.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_text(
        &mut self,
        surface: &mut Surface,
        family: FontFamily,
        px_size: u32,
        x: i32,
        y: i32,
        color: Color,
        text: &str,
        clip: Option<Rect>,
    ) -> TextStats {
        self.draw_text_weighted(
            surface,
            family,
            FontWeight::Regular,
            px_size,
            x,
            y,
            text,
            color,
            clip,
        )
    }

    /// Renders UTF-8 `text` in `(family, weight, px_size)` using true static multi-weight
    /// outlines (or synthetic fallback dilation when omitted), `Q6` (`26.6`) fractional pen
    /// accumulation, gamma-correct linear blending, and automatic multi-script bitmap fallback.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_text_weighted(
        &mut self,
        surface: &mut Surface,
        family: FontFamily,
        weight: FontWeight,
        px_size: u32,
        x: i32,
        y: i32,
        text: &str,
        color: Color,
        clip: Option<Rect>,
    ) -> TextStats {
        let Some((font_ref, use_synthetic)) = self.resolve_font(family, weight) else {
            let scale = fallback_scale_for_px(px_size);
            return if scale <= 1 {
                draw_text(surface, x, y, color, text, clip)
            } else {
                draw_text_aa(surface, x, y, color, text, scale, clip)
            };
        };
        let font = font_ref.clone();

        let px_size = px_size.clamp(MIN_PX_SIZE, MAX_PX_SIZE);
        let ascent = font.scaled_ascent(px_size);
        let line_h = font.line_height(px_size);
        let baseline_y = y.saturating_add(ascent);
        let apply_kern = family == FontFamily::Sans;
        let fallback_scale = fallback_scale_for_px(px_size);
        let extra_adv_q6 = if use_synthetic {
            i64::from(weight_advance_delta(family, weight)) << 6
        } else {
            0
        };

        let mut rel_pen_x_q6 = 0i64;
        let mut prev_gid: Option<u16> = None;
        let mut codepoints = 0u32;
        let mut replaced_count = 0u32;
        let mut utf8_buf = [0u8; 4];

        for ch in text.chars() {
            if matches!(ch, '\r' | '\n' | '\0') {
                continue;
            }
            let gid = font.glyph_id(ch);
            if gid == 0 && ch != ' ' {
                prev_gid = None;
                let s = ch.encode_utf8(&mut utf8_buf);
                let cur_x = x.saturating_add(((rel_pen_x_q6 + 32) >> 6) as i32);
                let fallback_h = (GLYPH_HEIGHT * fallback_scale) as i32;
                let fallback_y = baseline_y.saturating_sub(fallback_h - (fallback_h / 5).max(2));
                let st = if fallback_scale <= 1 {
                    draw_text(surface, cur_x, fallback_y, color, s, clip)
                } else {
                    draw_text_aa(surface, cur_x, fallback_y, color, s, fallback_scale, clip)
                };
                rel_pen_x_q6 = rel_pen_x_q6.saturating_add(i64::from(st.width) << 6);
                codepoints = codepoints.saturating_add(st.codepoints);
                replaced_count = replaced_count.saturating_add(st.replaced_count);
                continue;
            }
            if apply_kern && let Some(prev) = prev_gid {
                rel_pen_x_q6 = rel_pen_x_q6
                    .saturating_add(i64::from(font.scaled_kerning_q6(prev, gid, px_size)));
            }
            let draw_x = x.saturating_add(((rel_pen_x_q6 + 32) >> 6) as i32);
            if let Some(glyph) = self.atlas.get_or_rasterize_with_mode(
                family,
                &font,
                gid,
                px_size,
                weight,
                use_synthetic,
            ) {
                blit_alpha_glyph(surface, draw_x, baseline_y, glyph, color, clip);
                let adv_q6 = glyph_advance_q6(&font, family, gid, px_size, ch, extra_adv_q6);
                rel_pen_x_q6 = rel_pen_x_q6.saturating_add(adv_q6);
                prev_gid = Some(gid);
                codepoints = codepoints.saturating_add(1);
            } else {
                prev_gid = None;
                rel_pen_x_q6 = rel_pen_x_q6.saturating_add(i64::from((px_size / 2).max(4)) << 6);
            }
        }

        TextStats {
            width: ((rel_pen_x_q6 + 32) >> 6).max(0) as u32,
            height: line_h,
            codepoints,
            replaced_count,
        }
    }
}

/// Maps a legacy bitmap `scale` (`1..=3`) to crisp TrueType pixel sizes (`13`, `24`, `36`).
pub const fn scaled_px_size(scale: u8) -> u32 {
    match scale {
        0 | 1 => DEFAULT_UI_FONT_PX,
        2 => 24,
        _ => 36,
    }
}

const fn sans_weight_index(weight: FontWeight) -> usize {
    match weight {
        FontWeight::Regular => 0,
        FontWeight::Medium => 1,
        FontWeight::SemiBold => 2,
        FontWeight::Bold => 3,
    }
}

#[inline]
fn glyph_advance_q6(
    font: &TtfFont<'_>,
    family: FontFamily,
    gid: u16,
    px_size: u32,
    ch: char,
    extra_adv_q6: i64,
) -> i64 {
    if family == FontFamily::Mono {
        // Preserve exact integer cell pitch for fixed-width terminal/code grids.
        i64::from(font.advance_px(gid, px_size)) << 6
    } else {
        let base = i64::from(font.advance_q6(gid, px_size));
        if ch.is_whitespace() {
            base
        } else {
            base.saturating_add(extra_adv_q6)
        }
    }
}

const fn weight_advance_delta(family: FontFamily, weight: FontWeight) -> i32 {
    match (family, weight) {
        (FontFamily::Sans, FontWeight::SemiBold | FontWeight::Bold) => 1,
        _ => 0,
    }
}

/// Applies 1D horizontal morphological dilation to synthesize `Medium` (+1px 55% blend),
/// `SemiBold` (+1px 78% blend), or `Bold` (+1px 95% max) alpha coverage masks cleanly widening
/// non-empty glyphs by 1px when a caller did not provide a native static weight TTF.
fn apply_synthetic_weight(
    glyph: RasterizedGlyph,
    family: FontFamily,
    weight: FontWeight,
) -> RasterizedGlyph {
    if weight == FontWeight::Regular
        || glyph.width == 0
        || glyph.height == 0
        || glyph.alpha.is_empty()
    {
        return glyph;
    }

    let old_w = glyph.width as usize;
    let h = glyph.height as usize;
    let new_w = old_w + 1;
    let mut alpha = vec![0u8; new_w * h];

    for row in 0..h {
        let src_off = row * old_w;
        let dst_off = row * new_w;
        for col in 0..new_w {
            let cur = if col < old_w {
                glyph.alpha[src_off + col]
            } else {
                0
            };
            let left = if col > 0 {
                glyph.alpha[src_off + col - 1]
            } else {
                0
            };
            alpha[dst_off + col] = match weight {
                FontWeight::Regular => cur,
                FontWeight::Medium | FontWeight::SemiBold | FontWeight::Bold => {
                    // +1px horizontal Porter-Duff over dilation (`55%` / `76%` / `95%`),
                    // strictly monotonic per pixel across `Regular < Medium < SemiBold < Bold`.
                    let strength: u16 = match weight {
                        FontWeight::Medium => 140,
                        FontWeight::SemiBold => 195,
                        FontWeight::Bold => 242,
                        FontWeight::Regular => 0,
                    };
                    let shifted = ((u16::from(left) * strength + 127) / 255) as u8;
                    let inv = 255 - u16::from(cur);
                    cur.saturating_add(((inv * u16::from(shifted) + 127) / 255) as u8)
                }
            };
        }
    }

    RasterizedGlyph {
        width: glyph.width + 1,
        height: glyph.height,
        bearing_x: glyph.bearing_x,
        bearing_y: glyph.bearing_y,
        advance: glyph
            .advance
            .saturating_add(weight_advance_delta(family, weight)),
        alpha,
    }
}

const fn fallback_scale_for_px(px_size: u32) -> u32 {
    if px_size >= 32 {
        3
    } else if px_size >= 20 {
        2
    } else {
        1
    }
}
