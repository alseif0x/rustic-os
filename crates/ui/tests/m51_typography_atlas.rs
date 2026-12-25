// SPDX-License-Identifier: Apache-2.0
//! M51 System-Wide Proportional TrueType Typography & LRU Glyph Atlas tests.

use rustic_ui::{
    Color, DEFAULT_MONO_FONT_PX, DEFAULT_UI_FONT_PX, Desktop, FontFamily, Rect, Surface, TtfFont,
    TypographyEngine, glyph_atlas,
};

#[test]
fn bundled_sans_and_mono_parse_with_composites_and_kerning() {
    let sans = TtfFont::parse(glyph_atlas::BUNDLED_SANS_TTF).expect("parse rustic-sans.ttf");
    let mono = TtfFont::parse(glyph_atlas::BUNDLED_MONO_TTF).expect("parse rustic-mono.ttf");

    assert!(sans.glyph_count() >= 500);
    assert!(mono.glyph_count() >= 480);
    assert!(
        sans.kern_pair_count() >= 500,
        "expected rich kerning table in rustic-sans.ttf, got {}",
        sans.kern_pair_count()
    );
    assert_eq!(sans.units_per_em(), 2048);
    assert_eq!(mono.units_per_em(), 2048);
}

#[test]
fn composite_spanish_and_greek_glyphs_rasterize_antialiased() {
    let sans = TtfFont::parse(glyph_atlas::BUNDLED_SANS_TTF).expect("parse sans");
    for ch in [
        'á', 'é', 'í', 'ó', 'ú', 'ñ', 'Á', 'É', 'Ñ', 'ü', '¿', '¡', 'Ω', 'α', 'β',
    ] {
        let gid = sans.glyph_id(ch);
        assert_ne!(gid, 0, "missing glyph id for '{ch}'");
        let raster = sans
            .rasterize(gid, 16)
            .unwrap_or_else(|| panic!("failed to rasterize '{ch}' (gid {gid})"));
        assert!(
            raster.width > 0 && raster.height > 0,
            "empty bitmap for '{ch}'"
        );
        let lit = raster.alpha.iter().filter(|&&a| a > 0).count();
        assert!(lit >= 8, "too few lit pixels ({lit}) for '{ch}'");
        let has_aa = raster.alpha.iter().any(|&a| a > 0 && a < 255);
        assert!(has_aa, "expected 4x4 anti-aliased edge coverage for '{ch}'");
    }
}

#[test]
fn proportional_sans_width_and_kerning_pairs() {
    let sans = TtfFont::parse(glyph_atlas::BUNDLED_SANS_TTF).expect("parse sans");
    let engine = TypographyEngine::new();

    let (narrow_w, _) = engine.measure_text(FontFamily::Sans, DEFAULT_UI_FONT_PX, "iiiiii");
    let (wide_w, _) = engine.measure_text(FontFamily::Sans, DEFAULT_UI_FONT_PX, "WWWWWW");
    assert!(
        narrow_w * 2 < wide_w,
        "expected proportional sans width: narrow={narrow_w}, wide={wide_w}"
    );

    let gid_a = sans.glyph_id('A');
    let gid_v = sans.glyph_id('V');
    let gid_t = sans.glyph_id('T');
    let gid_o = sans.glyph_id('o');
    assert!(
        sans.kerning(gid_a, gid_v) < 0,
        "expected negative kerning for AV pair"
    );
    assert!(
        sans.kerning(gid_t, gid_o) < 0,
        "expected negative kerning for To pair"
    );

    let unkerned = 3 * (sans.advance_px(gid_a, 24) + sans.advance_px(gid_v, 24)) as u32;
    let (kerned, _) = engine.measure_text(FontFamily::Sans, 24, "AVAVAV");
    assert!(
        kerned < unkerned,
        "expected kerned AVAVAV ({kerned}) < unkerned ({unkerned})"
    );
}

#[test]
fn monospace_exact_eight_pixel_cell_alignment() {
    let mono = TtfFont::parse(glyph_atlas::BUNDLED_MONO_TTF).expect("parse mono");
    for ch in [' ', 'i', 'l', 'M', 'W', '0', '9', '{', '}', 'ñ', '─'] {
        let gid = mono.glyph_id(ch);
        assert_ne!(gid, 0, "missing mono glyph for '{ch}'");
        assert_eq!(
            mono.advance_px(gid, DEFAULT_MONO_FONT_PX),
            8,
            "expected exact 8px cell advance for mono '{ch}' at {DEFAULT_MONO_FONT_PX}px"
        );
    }
}

#[test]
fn lru_glyph_atlas_hits_misses_and_eviction() {
    let mut engine = TypographyEngine::with_capacity(4);
    let mut surf = Surface::new(200, 40, Color::BLACK);

    // First draw: 4 distinct chars -> 4 misses, 4 hits on repeats.
    let _ = engine.draw_text(
        &mut surf,
        FontFamily::Sans,
        DEFAULT_UI_FONT_PX,
        4,
        4,
        Color::WHITE,
        "AABBCCDD",
        None,
    );
    let s1 = engine.stats();
    assert!(s1.ttf_enabled);
    assert_eq!(s1.entries, 4);
    assert_eq!(s1.misses, 4);
    assert_eq!(s1.hits, 4);
    assert_eq!(s1.evictions, 0);

    // Touch 'A' so 'B' becomes LRU, then insert 'E' -> evicts 'B', keeps 'A'.
    let _ = engine.draw_text(
        &mut surf,
        FontFamily::Sans,
        DEFAULT_UI_FONT_PX,
        4,
        20,
        Color::WHITE,
        "AE",
        None,
    );
    let s2 = engine.stats();
    assert_eq!(s2.entries, 4);
    assert_eq!(s2.evictions, 1);
    assert_eq!(s2.hits, 5); // 'A' hit
    assert_eq!(s2.misses, 5); // 'E' missed

    // Drawing 'A' again must still hit (it was refreshed before 'E' arrived).
    let _ = engine.draw_text(
        &mut surf,
        FontFamily::Sans,
        DEFAULT_UI_FONT_PX,
        4,
        20,
        Color::WHITE,
        "A",
        None,
    );
    assert_eq!(engine.stats().hits, 6);
    assert_eq!(engine.stats().misses, 5);
}

#[test]
fn mixed_spanish_greek_cjk_fallback_has_zero_replacement() {
    let mut engine = TypographyEngine::new();
    let mut surf = Surface::new(420, 48, Color::BLACK);
    let sample = "¡Hola España! Ωαβ 日本語 中文";
    let stats = engine.draw_text(
        &mut surf,
        FontFamily::Sans,
        DEFAULT_UI_FONT_PX,
        8,
        8,
        Color::WHITE,
        sample,
        None,
    );
    assert_eq!(stats.replaced_count, 0, "expected zero U+FFFD replacements");
    assert_eq!(stats.codepoints, sample.chars().count() as u32);
    assert!(stats.width > 120);
    let lit = surf
        .pixels()
        .iter()
        .filter(|&&p| p != Color::BLACK.to_argb_u32())
        .count();
    assert!(
        lit > 150,
        "expected rendered pixels across all scripts, got {lit}"
    );
}

#[test]
fn desktop_compositor_uses_proportional_ttf_atlas_across_frames() {
    let mut desktop = Desktop::new(1024, 768);
    desktop.set_status_text("alice | V:OK | 14:25 UTC");
    let _win = desktop
        .open_window(
            10,
            String::from("RusticOS — España Ω"),
            Rect::new(60, 60, 420, 260),
        )
        .expect("open window");
    let _ = desktop.render();
    let s1 = desktop.typography_stats();
    assert!(s1.ttf_enabled);
    assert!(
        s1.entries > 10,
        "expected cached chrome glyphs, got {}",
        s1.entries
    );
    assert!(s1.hits > 0, "expected glyph atlas reuse within first frame");

    // Re-rendering after theme flip should overwhelmingly hit the warm LRU glyph atlas.
    desktop.set_theme(rustic_ui::ThemeMode::Light);
    let _ = desktop.render();
    let s2 = desktop.typography_stats();
    assert_eq!(
        s2.misses, s1.misses,
        "second frame with identical strings should incur zero extra glyph rasterizations"
    );
    assert!(
        s2.hits > s1.hits + 20,
        "expected warm atlas hits on second frame: before={}, after={}",
        s1.hits,
        s2.hits
    );
}
