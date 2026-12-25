// SPDX-License-Identifier: Apache-2.0
//! Bounded LRU anti-aliased TrueType glyph atlas cache and unified system-wide
//! [`TypographyEngine`] for RusticOS (`M51`).
//!
//! Renders proportional Sans (with horizontal kerning) and fixed-cell Monospace
//! TrueType glyphs into an LRU-evicting alpha-coverage cache, automatically falling
//! back to [`crate::font`] for scripts not covered by the bundled SFNT subsets
//! (such as CJK) with zero replacement-character regressions.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::color::Color;
use crate::font::{GLYPH_HEIGHT, GLYPH_WIDTH, TextStats, draw_text, draw_text_aa};
use crate::surface::{Rect, Surface};
use crate::ttf::{RasterizedGlyph, TtfFont, blit_alpha_glyph};

/// Default proportional UI font pixel size (`ascent ≈ 12px`, `line_height ≈ 15px`).
pub const DEFAULT_UI_FONT_PX: u32 = 13;
/// Default monospace code/terminal font pixel size (`advance = 8px` exact for `rustic-mono.ttf`).
pub const DEFAULT_MONO_FONT_PX: u32 = 13;
/// Default bounded LRU glyph atlas capacity (entries across `(family, gid, px_size)`).
pub const DEFAULT_ATLAS_CAPACITY: usize = 512;

/// Bundled subsetted proportional TrueType font (DejaVu Sans derivative, renamed per license).
#[cfg(feature = "bundled-fonts")]
pub static BUNDLED_SANS_TTF: &[u8] = include_bytes!("../assets/rustic-sans.ttf");

/// Bundled subsetted monospace TrueType font (DejaVu Sans Mono derivative, renamed per license).
#[cfg(feature = "bundled-fonts")]
pub static BUNDLED_MONO_TTF: &[u8] = include_bytes!("../assets/rustic-mono.ttf");

/// Typography family selector for system-wide compositor and scene text rendering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FontFamily {
    /// Proportional TrueType Sans with horizontal kerning (desktop chrome, semantic widgets, UI apps).
    Sans,
    /// Fixed-width TrueType Monospace (terminal cells, code editor buffers, tabular output).
    Mono,
}

/// Lookup key for a single rasterized glyph in [`GlyphAtlas`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct AtlasKey {
    family: FontFamily,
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

/// Bounded LRU cache of pre-rasterized 4×4 anti-aliased [`RasterizedGlyph`] bitmaps.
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

    /// Fetches a cached glyph or rasterizes and inserts it (evicting the least-recently-used entry
    /// when at capacity).
    pub fn get_or_rasterize(
        &mut self,
        family: FontFamily,
        font: &TtfFont<'_>,
        gid: u16,
        px_size: u32,
    ) -> Option<&RasterizedGlyph> {
        let clamped_px = px_size.clamp(6, 96);
        let key = AtlasKey {
            family,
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
        let glyph = font.rasterize(gid, clamped_px)?;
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

/// System-wide typography engine combining proportional Sans & monospace TrueType fonts,
/// an LRU anti-aliased [`GlyphAtlas`], and automatic Unicode bitmap fallback.
#[derive(Clone, Debug)]
pub struct TypographyEngine {
    sans: Option<TtfFont<'static>>,
    mono: Option<TtfFont<'static>>,
    atlas: GlyphAtlas,
}

impl Default for TypographyEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl TypographyEngine {
    /// Creates a [`TypographyEngine`] initialized with bundled TrueType fonts (when the
    /// `bundled-fonts` Cargo feature is enabled) and [`DEFAULT_ATLAS_CAPACITY`].
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_ATLAS_CAPACITY)
    }

    /// Creates a [`TypographyEngine`] with bundled fonts and custom LRU `capacity`.
    pub fn with_capacity(capacity: usize) -> Self {
        #[cfg(feature = "bundled-fonts")]
        {
            Self::from_static_fonts(Some(BUNDLED_SANS_TTF), Some(BUNDLED_MONO_TTF), capacity)
        }
        #[cfg(not(feature = "bundled-fonts"))]
        {
            Self::from_static_fonts(None, None, capacity)
        }
    }

    /// Creates a [`TypographyEngine`] from caller-supplied static SFNT byte slices.
    pub fn from_static_fonts(
        sans_bytes: Option<&'static [u8]>,
        mono_bytes: Option<&'static [u8]>,
        capacity: usize,
    ) -> Self {
        let sans = sans_bytes.and_then(|b| TtfFont::parse(b).ok());
        let mono = mono_bytes.and_then(|b| TtfFont::parse(b).ok());
        Self {
            sans,
            mono,
            atlas: GlyphAtlas::new(capacity),
        }
    }

    /// Returns `true` when at least one TrueType font is active.
    pub const fn ttf_enabled(&self) -> bool {
        self.sans.is_some() || self.mono.is_some()
    }

    /// Borrows the parsed [`TtfFont`] for `family`, if loaded.
    pub fn font(&self, family: FontFamily) -> Option<&TtfFont<'static>> {
        match family {
            FontFamily::Sans => self.sans.as_ref().or(self.mono.as_ref()),
            FontFamily::Mono => self.mono.as_ref().or(self.sans.as_ref()),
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

    /// Measures `(width, height)` in pixels for single-line UTF-8 `text` in `(family, px_size)`.
    pub fn measure_text(&self, family: FontFamily, px_size: u32, text: &str) -> (u32, u32) {
        let Some(font) = self.font(family) else {
            let scale = (px_size / GLYPH_HEIGHT).clamp(1, 3);
            let count = text
                .chars()
                .filter(|&c| !matches!(c, '\r' | '\n' | '\0'))
                .count() as u32;
            return (count * GLYPH_WIDTH * scale, GLYPH_HEIGHT * scale);
        };
        let px_size = px_size.clamp(6, 96);
        let apply_kern = family == FontFamily::Sans;
        let fallback_scale = fallback_scale_for_px(px_size);
        let mut pen_x = 0i32;
        let mut prev_gid: Option<u16> = None;

        for ch in text.chars() {
            if matches!(ch, '\r' | '\n' | '\0') {
                continue;
            }
            let gid = font.glyph_id(ch);
            if gid == 0 && ch != ' ' {
                prev_gid = None;
                pen_x = pen_x.saturating_add((GLYPH_WIDTH * fallback_scale) as i32);
                continue;
            }
            if apply_kern && let Some(prev) = prev_gid {
                pen_x = pen_x.saturating_add(font.scaled_kerning(prev, gid, px_size));
            }
            pen_x = pen_x.saturating_add(font.advance_px(gid, px_size));
            prev_gid = Some(gid);
        }
        (pen_x.max(0) as u32, font.line_height(px_size))
    }

    /// Renders UTF-8 `text` in `(family, px_size)` using the LRU anti-aliased glyph atlas,
    /// seamlessly falling back to the embedded multi-script rasterizer for uncovered codepoints.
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
        let font = match family {
            FontFamily::Sans => self.sans.as_ref().or(self.mono.as_ref()).cloned(),
            FontFamily::Mono => self.mono.as_ref().or(self.sans.as_ref()).cloned(),
        };
        let Some(font) = font else {
            let scale = fallback_scale_for_px(px_size);
            return if scale <= 1 {
                draw_text(surface, x, y, color, text, clip)
            } else {
                draw_text_aa(surface, x, y, color, text, scale, clip)
            };
        };

        let px_size = px_size.clamp(6, 96);
        let ascent = font.scaled_ascent(px_size);
        let line_h = font.line_height(px_size);
        let baseline_y = y.saturating_add(ascent);
        let apply_kern = family == FontFamily::Sans;
        let fallback_scale = fallback_scale_for_px(px_size);

        let mut pen_x = x;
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
                let fallback_h = (GLYPH_HEIGHT * fallback_scale) as i32;
                let fallback_y = baseline_y.saturating_sub(fallback_h - (fallback_h / 5).max(2));
                let st = if fallback_scale <= 1 {
                    draw_text(surface, pen_x, fallback_y, color, s, clip)
                } else {
                    draw_text_aa(surface, pen_x, fallback_y, color, s, fallback_scale, clip)
                };
                pen_x = pen_x.saturating_add(st.width as i32);
                codepoints = codepoints.saturating_add(st.codepoints);
                replaced_count = replaced_count.saturating_add(st.replaced_count);
                continue;
            }
            if apply_kern && let Some(prev) = prev_gid {
                pen_x = pen_x.saturating_add(font.scaled_kerning(prev, gid, px_size));
            }
            if let Some(glyph) = self.atlas.get_or_rasterize(family, &font, gid, px_size) {
                blit_alpha_glyph(surface, pen_x, baseline_y, glyph, color, clip);
                pen_x = pen_x.saturating_add(glyph.advance);
                prev_gid = Some(gid);
                codepoints = codepoints.saturating_add(1);
            } else {
                prev_gid = None;
                pen_x = pen_x.saturating_add((px_size / 2).max(4) as i32);
            }
        }

        TextStats {
            width: pen_x.saturating_sub(x).max(0) as u32,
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

const fn fallback_scale_for_px(px_size: u32) -> u32 {
    if px_size >= 32 {
        3
    } else if px_size >= 20 {
        2
    } else {
        1
    }
}
