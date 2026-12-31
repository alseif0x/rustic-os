// SPDX-License-Identifier: Apache-2.0
//! M51 System-Wide Proportional TrueType Typography & LRU Glyph Atlas tests.

#[cfg(feature = "bundled-fonts")]
use std::collections::BTreeSet;

use rustic_ui::{Color, DEFAULT_UI_FONT_PX, FontFamily, Surface, TypographyEngine, gamma};
#[cfg(feature = "bundled-fonts")]
use rustic_ui::{DEFAULT_MONO_FONT_PX, Desktop, FontWeight, Rect, TtfFont, glyph_atlas};

#[cfg(feature = "bundled-fonts")]
#[test]
fn bundled_sans_and_mono_parse_with_composites_and_kerning() {
    let sans_weights = [
        ("rustic-sans.ttf", glyph_atlas::BUNDLED_SANS_TTF),
        (
            "rustic-sans-medium.ttf",
            glyph_atlas::BUNDLED_SANS_MEDIUM_TTF,
        ),
        (
            "rustic-sans-semibold.ttf",
            glyph_atlas::BUNDLED_SANS_SEMIBOLD_TTF,
        ),
        ("rustic-sans-bold.ttf", glyph_atlas::BUNDLED_SANS_BOLD_TTF),
    ];
    for (name, bytes) in sans_weights {
        let font = TtfFont::parse(bytes).unwrap_or_else(|e| panic!("parse {name}: {e:?}"));
        assert!(
            font.glyph_count() >= 300,
            "{name} glyph_count={} < 300",
            font.glyph_count()
        );
        assert!(
            font.kern_pair_count() >= 2000,
            "expected rich kerning table in {name}, got {}",
            font.kern_pair_count()
        );
        assert_eq!(font.units_per_em(), 2048, "{name} units_per_em");
    }

    for (name, bytes) in [
        ("rustic-mono.ttf", glyph_atlas::BUNDLED_MONO_TTF),
        ("rustic-mono-bold.ttf", glyph_atlas::BUNDLED_MONO_BOLD_TTF),
    ] {
        let mono = TtfFont::parse(bytes).unwrap_or_else(|e| panic!("parse {name}: {e:?}"));
        assert!(
            mono.glyph_count() >= 450,
            "{name} glyph_count={} < 450",
            mono.glyph_count()
        );
        assert_eq!(mono.units_per_em(), 1000, "{name} units_per_em");
    }
}

#[cfg(feature = "bundled-fonts")]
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

#[cfg(feature = "bundled-fonts")]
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

#[cfg(feature = "bundled-fonts")]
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

#[cfg(feature = "bundled-fonts")]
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

#[cfg(feature = "bundled-fonts")]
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

#[cfg(feature = "bundled-fonts")]
#[test]
fn analytic_area_rasterizer_supports_144px_256_levels_and_nonzero_holes() {
    let sans = TtfFont::parse(glyph_atlas::BUNDLED_SANS_TTF).expect("parse sans");
    let gid_o = sans.glyph_id('O');
    assert_ne!(gid_o, 0);

    let g144 = sans.rasterize(gid_o, 144).expect("rasterize O at 144px");
    assert!(g144.width > 64 && g144.width <= 192);
    assert!(g144.height > 80 && g144.height <= 192);
    // Clamping above 144px produces identical dimensions and bitmap.
    let g200 = sans.rasterize(gid_o, 200).expect("rasterize O clamped");
    assert_eq!(g144, g200);

    // Analytic trapezoidal area coverage produces far more than 16 discrete alpha levels.
    let distinct_mid: BTreeSet<u8> = g144
        .alpha
        .iter()
        .copied()
        .filter(|&a| a > 0 && a < 255)
        .collect();
    assert!(
        distinct_mid.len() >= 48,
        "expected rich 256-level analytic AA coverage, got only {} intermediate levels",
        distinct_mid.len()
    );

    // Interior counter hole of 'O' must remain empty (`alpha == 0`).
    let cx = (g144.width / 2) as usize;
    let cy = (g144.height / 2) as usize;
    assert_eq!(
        g144.alpha[cy * g144.width as usize + cx],
        0,
        "center counter of 'O' must be hollow under non-zero winding"
    );
}

#[cfg(feature = "bundled-fonts")]
#[test]
fn multi_weight_real_outlines_zero_synthetic_dilation_and_q6_spacing() {
    let mut engine = TypographyEngine::new();
    let weights = [
        (FontWeight::Regular, glyph_atlas::BUNDLED_SANS_TTF),
        (FontWeight::Medium, glyph_atlas::BUNDLED_SANS_MEDIUM_TTF),
        (FontWeight::SemiBold, glyph_atlas::BUNDLED_SANS_SEMIBOLD_TTF),
        (FontWeight::Bold, glyph_atlas::BUNDLED_SANS_BOLD_TTF),
    ];

    // Real Inter weights must show strictly increasing ink coverage with zero synthetic dilation.
    let mut prev_ink = 0u64;
    for (w, bytes) in weights {
        let direct = TtfFont::parse(bytes).expect("parse weight");
        let gid = direct.glyph_id('H');
        let g = direct.rasterize(gid, 20).expect("rasterize H");
        let ink: u64 = g.alpha.iter().map(|&a| u64::from(a)).sum();
        assert!(
            ink > prev_ink,
            "expected strictly increasing real outline ink for {w:?}: prev={prev_ink}, cur={ink}"
        );
        prev_ink = ink;

        // Drawing via TypographyEngine must match direct rasterization pixel-for-pixel.
        let mut s_eng = Surface::new(40, 40, Color::BLACK);
        let mut s_dir = Surface::new(40, 40, Color::BLACK);
        let _ = engine.draw_text_weighted(
            &mut s_eng,
            FontFamily::Sans,
            w,
            20,
            4,
            4,
            "H",
            Color::WHITE,
            None,
        );
        let _ = rustic_ui::draw_ttf_text(&mut s_dir, &direct, 20, 4, 4, Color::WHITE, "H", None);
        assert_eq!(
            s_eng.pixels(),
            s_dir.pixels(),
            "TypographyEngine should rasterize real {w:?} outline without synthetic dilation"
        );
    }

    // Real JetBrainsMonoNL Bold has strictly more ink than Regular and zero synthetic widening.
    let mono_reg = TtfFont::parse(glyph_atlas::BUNDLED_MONO_TTF).expect("mono reg");
    let mono_bold = TtfFont::parse(glyph_atlas::BUNDLED_MONO_BOLD_TTF).expect("mono bold");
    let r_m = mono_reg.rasterize(mono_reg.glyph_id('M'), 16).unwrap();
    let b_m = mono_bold.rasterize(mono_bold.glyph_id('M'), 16).unwrap();
    let ink_mr: u64 = r_m.alpha.iter().map(|&a| u64::from(a)).sum();
    let ink_mb: u64 = b_m.alpha.iter().map(|&a| u64::from(a)).sum();
    assert!(
        ink_mb > ink_mr,
        "mono bold ink ({ink_mb}) <= reg ({ink_mr})"
    );

    // Custom single-font engine falls back cleanly to synthetic dilation for non-Regular weights.
    let mut custom =
        TypographyEngine::from_static_fonts(Some(glyph_atlas::BUNDLED_SANS_TTF), None, 64);
    let mut s_custom_reg = Surface::new(120, 32, Color::BLACK);
    let mut s_custom_sb = Surface::new(120, 32, Color::BLACK);
    let _ = custom.draw_text_weighted(
        &mut s_custom_reg,
        FontFamily::Sans,
        FontWeight::Regular,
        16,
        4,
        4,
        "Hello",
        Color::WHITE,
        None,
    );
    let _ = custom.draw_text_weighted(
        &mut s_custom_sb,
        FontFamily::Sans,
        FontWeight::SemiBold,
        16,
        4,
        4,
        "Hello",
        Color::WHITE,
        None,
    );
    let sum_luma = |s: &Surface| -> u64 {
        s.pixels()
            .iter()
            .map(|&p| u64::from(Color::from_argb_u32(p).r))
            .sum()
    };
    assert!(sum_luma(&s_custom_sb) > sum_luma(&s_custom_reg));

    // Q6 fixed-point advance & kerning parity between measure and draw across 12..=16px.
    for px in 12..=16u32 {
        for w in [
            FontWeight::Regular,
            FontWeight::Medium,
            FontWeight::SemiBold,
            FontWeight::Bold,
        ] {
            let sample = "AVATAR Typography iiiiii mmmmmm";
            let mut surf = Surface::new(360, 40, Color::BLACK);
            let measured = engine.measure_text_weighted(FontFamily::Sans, w, px, sample);
            let drawn = engine.draw_text_weighted(
                &mut surf,
                FontFamily::Sans,
                w,
                px,
                4,
                4,
                sample,
                Color::WHITE,
                None,
            );
            assert_eq!(measured, (drawn.width, drawn.height), "px={px} w={w:?}");
        }
    }
}

#[test]
fn gamma_srgb_tables_and_linear_glyph_blending_with_stem_darkening() {
    assert_eq!(gamma::SRGB_TO_LINEAR[0], 0);
    assert_eq!(gamma::SRGB_TO_LINEAR[255], 4095);
    assert_eq!(gamma::SRGB_TO_LINEAR[128], 899);
    for i in 1..256 {
        assert!(gamma::SRGB_TO_LINEAR[i] >= gamma::SRGB_TO_LINEAR[i - 1]);
    }

    assert_eq!(gamma::LINEAR_TO_SRGB[0], 0);
    assert_eq!(gamma::LINEAR_TO_SRGB[4095], 255);
    assert_eq!(gamma::LINEAR_TO_SRGB[2048], 186);
    for j in 1..4096 {
        assert!(gamma::LINEAR_TO_SRGB[j] >= gamma::LINEAR_TO_SRGB[j - 1]);
    }

    // Fast paths preserve bg at alpha==0 and opaque fg at alpha==255.
    let bg = Color::rgb(30, 40, 50);
    let fg = Color::rgb(240, 220, 180);
    assert_eq!(gamma::blend_glyph_linear_srgb(bg, fg, 0), bg);
    assert_eq!(gamma::blend_glyph_linear_srgb(bg, fg, 255), fg);

    // Light-on-dark 50% coverage blends in linear light (~186 sRGB, brighter than naive 128).
    let light_mid = gamma::blend_glyph_linear_srgb(Color::BLACK, Color::WHITE, 128);
    assert_eq!(light_mid.a, 255);
    assert!(
        (184..=188).contains(&light_mid.r),
        "expected linear sRGB midpoint ~186, got {}",
        light_mid.r
    );

    // Dark-on-light 50% coverage applies subtle stem darkening (< 186) while remaining
    // gamma-corrected (> 128) and strictly monotonic from alpha=0..=255.
    let dark_mid = gamma::blend_glyph_linear_srgb(Color::WHITE, Color::BLACK, 128);
    assert_eq!(dark_mid.a, 255);
    assert!(
        dark_mid.r > 140 && dark_mid.r < light_mid.r - 10,
        "expected crisp stem-darkened light-mode midpoint, got {}",
        dark_mid.r
    );
    let mut prev = 255u8;
    for a in 0..=255u8 {
        let c = gamma::blend_glyph_linear_srgb(Color::WHITE, Color::BLACK, a);
        assert_eq!(c.a, 255);
        assert!(c.r <= prev, "non-monotonic dark-on-light blend at a={a}");
        prev = c.r;
    }
}
