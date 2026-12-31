// SPDX-License-Identifier: Apache-2.0
//! M90 Wave 1B tests: SDF vector icons, AA HiDPI directional cursors, Q16 animations
//! (easings, tweens, critically damped springs), synthetic font weights + vertical centering,
//! and damage-clipped cursor save-under / blitting helpers.

use std::collections::BTreeSet;

use rustic_ui::{
    Color, CursorSaveUnder, CursorShape, DEFAULT_ICON_ATLAS_CAPACITY, IconAtlas, IconId,
    MAX_ICON_SIZE_PX, Q16_ONE, Rect, Spring1D, Surface, Tween, blit_surface_clipped, cursor_bounds,
    damage_union, draw_cursor_aa, ease_in_out_cubic, ease_out_cubic, ease_out_quad, lerp_q16,
    rasterize_icon, rect_intersects_damage,
};
#[cfg(feature = "bundled-fonts")]
use rustic_ui::{
    DEFAULT_ATLAS_CAPACITY, FontFamily, FontWeight, GlyphAtlas, TtfFont, TypographyEngine,
    glyph_atlas,
};

fn fnv1a_bytes(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn fnv1a_u32s(words: &[u32]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &w in words {
        for b in w.to_le_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    }
    h
}

// ---------------------------------------------------------------------------
// 1. SDF Vector Icons & Bounded LRU IconAtlas
// ---------------------------------------------------------------------------

#[test]
fn icon_id_catalog_complete_and_roundtrips_u16() {
    assert_eq!(IconId::ALL.len(), 90);
    assert_eq!(MAX_ICON_SIZE_PX, 96);
    assert_eq!(IconId::HexLogo as u16, 1);
    assert_eq!(IconId::Calendar as u16, 59);
    assert_eq!(IconId::Wifi0 as u16, 60);
    assert_eq!(IconId::Wifi1 as u16, 61);
    assert_eq!(IconId::Wifi2 as u16, 62);
    assert_eq!(IconId::Wifi3 as u16, 63);
    assert_eq!(IconId::Wifi4 as u16, 64);
    assert_eq!(IconId::LockOpen as u16, 65);
    assert_eq!(IconId::Eye as u16, 66);
    assert_eq!(IconId::EyeOff as u16, 67);
    assert_eq!(IconId::ChevronUp as u16, 68);
    assert_eq!(IconId::CheckCircle as u16, 69);
    assert_eq!(IconId::Spinner as u16, 70);
    assert_eq!(IconId::Warning as u16, 71);
    assert_eq!(IconId::Info as u16, 72);
    assert_eq!(IconId::Trash as u16, 73);
    assert_eq!(IconId::Copy as u16, 74);
    assert_eq!(IconId::Edit as u16, 75);
    assert_eq!(IconId::BrightnessLow as u16, 76);
    assert_eq!(IconId::BrightnessHigh as u16, 77);
    assert_eq!(IconId::Battery0 as u16, 78);
    assert_eq!(IconId::Battery25 as u16, 79);
    assert_eq!(IconId::Battery50 as u16, 80);
    assert_eq!(IconId::Battery75 as u16, 81);
    assert_eq!(IconId::Battery100 as u16, 82);
    assert_eq!(IconId::BatteryCharging as u16, 83);
    assert_eq!(IconId::VolumeLow as u16, 84);
    assert_eq!(IconId::VolumeMed as u16, 85);
    assert_eq!(IconId::VolumeHigh as u16, 86);
    assert_eq!(IconId::Star as u16, 87);
    assert_eq!(IconId::StarFilled as u16, 88);
    assert_eq!(IconId::Download as u16, 89);
    assert_eq!(IconId::Bookmark as u16, 90);
    assert_eq!(IconId::from_u16(0), None);
    assert_eq!(IconId::from_u16(91), None);
    assert_eq!(IconId::from_u16(u16::MAX), None);

    for (idx, &icon) in IconId::ALL.iter().enumerate() {
        let id = (idx + 1) as u16;
        assert_eq!(icon as u16, id);
        assert_eq!(IconId::from_u16(id), Some(icon));
    }
}

#[test]
fn all_icons_rasterize_cleanly_antialiased_and_distinct() {
    let mut hashes_24 = BTreeSet::new();

    for &icon in IconId::ALL {
        for size in [12u32, 16, 20, 24, 32, 48] {
            let (sz, alpha) = rasterize_icon(icon, size);
            assert_eq!(sz, size);
            assert_eq!(alpha.len(), (size * size) as usize);

            let lit = alpha.iter().filter(|&&a| a > 0).count();
            let total = (size * size) as usize;
            assert!(
                lit >= 8 && lit < total,
                "icon {icon:?} at {size}px had invalid lit count {lit}/{total}"
            );

            if size >= 16 {
                let has_aa = alpha.iter().any(|&a| a > 0 && a < 255);
                assert!(
                    has_aa,
                    "icon {icon:?} at {size}px lacked analytic anti-aliased edge pixels"
                );
            }
        }

        let (_, alpha24) = rasterize_icon(icon, 24);
        let hash = fnv1a_bytes(&alpha24);
        assert!(
            hashes_24.insert(hash),
            "icon {icon:?} collided at 24px with another icon bitmap"
        );
    }
    assert_eq!(hashes_24.len(), IconId::ALL.len());

    // Native 2x HiDPI icon sizes up to 96px (48dp@2x) rasterize cleanly and clamp above 96px.
    let (sz96, alpha96) = rasterize_icon(IconId::StarFilled, 96);
    assert_eq!(sz96, 96);
    assert_eq!(alpha96.len(), 96 * 96);
    assert!(alpha96.contains(&255));
    assert!(alpha96.iter().any(|&a| a > 0 && a < 255));
    let (sz_clamped, _) = rasterize_icon(IconId::StarFilled, 160);
    assert_eq!(sz_clamped, MAX_ICON_SIZE_PX);
}

#[test]
fn icon_atlas_lru_cache_hits_evictions_and_clipping() {
    let default_atlas = IconAtlas::new();
    assert_eq!(default_atlas.capacity(), DEFAULT_ICON_ATLAS_CAPACITY);
    assert_eq!(DEFAULT_ICON_ATLAS_CAPACITY, 256);
    assert!(default_atlas.is_empty());

    let mut atlas = IconAtlas::with_capacity(3);
    let mut surf = Surface::new(64, 64, Color::BLACK);
    let full = surf.bounds();

    // 3 distinct misses.
    atlas.draw_icon(&mut surf, IconId::HexLogo, 4, 4, 24, Color::WHITE, full);
    atlas.draw_icon(&mut surf, IconId::Search, 32, 4, 24, Color::WHITE, full);
    atlas.draw_icon(&mut surf, IconId::Terminal, 4, 32, 24, Color::WHITE, full);
    assert_eq!(atlas.len(), 3);
    assert_eq!(atlas.misses(), 3);
    assert_eq!(atlas.hits(), 0);
    assert_eq!(atlas.evictions(), 0);

    // Touch HexLogo so Search becomes LRU, then draw Settings -> evicts Search.
    atlas.draw_icon(&mut surf, IconId::HexLogo, 4, 4, 24, Color::WHITE, full);
    assert_eq!(atlas.hits(), 1);
    atlas.draw_icon(&mut surf, IconId::Settings, 32, 32, 24, Color::WHITE, full);
    assert_eq!(atlas.len(), 3);
    assert_eq!(atlas.misses(), 4);
    assert_eq!(atlas.evictions(), 1);

    // HexLogo must still be cached.
    atlas.draw_icon(&mut surf, IconId::HexLogo, 4, 4, 24, Color::WHITE, full);
    assert_eq!(atlas.hits(), 2);
    assert_eq!(atlas.misses(), 4);

    // Clipping test: draw strictly inside clip sub-rectangle, verify zero writes outside clip.
    let mut clipped = Surface::new(64, 64, Color::DESKTOP_BG);
    let bg = Color::DESKTOP_BG.to_argb_u32();
    let clip = Rect::new(18, 18, 12, 12);
    atlas.draw_icon(
        &mut clipped,
        IconId::HexLogo,
        10,
        10,
        28,
        Color::WHITE,
        clip,
    );

    let mut inside_lit = 0usize;
    for y in 0..64i32 {
        for x in 0..64i32 {
            let px = clipped.get_pixel(x, y).unwrap().to_argb_u32();
            if clip.contains_point(x, y) {
                if px != bg {
                    inside_lit += 1;
                }
            } else {
                assert_eq!(px, bg, "draw_icon leaked outside clip at ({x}, {y})");
            }
        }
    }
    assert!(inside_lit > 10, "expected icon pixels inside clip region");

    // Transparent color and partially offscreen coords are safe no-panics.
    let before = clipped.pixels().to_vec();
    let clipped_bounds = clipped.bounds();
    atlas.draw_icon(
        &mut clipped,
        IconId::Power,
        -10,
        -10,
        24,
        Color::TRANSPARENT,
        clipped_bounds,
    );
    assert_eq!(clipped.pixels(), before.as_slice());

    atlas.clear();
    assert!(atlas.is_empty());
}

// ---------------------------------------------------------------------------
// 2. AA Directional Cursors & HiDPI Scaling
// ---------------------------------------------------------------------------

#[test]
fn cursors_render_antialiased_within_exact_bounds_across_hidpi_scales() {
    let shapes = [
        CursorShape::Arrow,
        CursorShape::ResizeEW,
        CursorShape::ResizeNS,
        CursorShape::ResizeNWSE,
        CursorShape::ResizeNESW,
        CursorShape::Move,
        CursorShape::Hand,
        CursorShape::Text,
    ];
    let bg_color = Color::rgb(0x64, 0x74, 0x8B);
    let bg_u32 = bg_color.to_argb_u32();

    let mut shape_hashes = BTreeSet::new();
    for shape in shapes {
        let mut prev_dim = 0u32;
        let mut prev_lit = 0usize;
        for scale in [100u32, 125, 150, 175, 200] {
            let mut surf = Surface::new(160, 160, bg_color);
            let bounds = cursor_bounds(80, 80, shape, scale);
            assert!(
                bounds.w > prev_dim && bounds.h > prev_dim,
                "expected cursor_bounds to grow at {scale}% for {shape:?}"
            );
            prev_dim = bounds.w;

            draw_cursor_aa(&mut surf, 80, 80, shape, scale);

            let mut lit = 0usize;
            let mut has_bright = false;
            let mut has_dark = false;
            let mut has_aa_or_shadow = false;
            for y in 0..160i32 {
                for x in 0..160i32 {
                    let c = surf.get_pixel(x, y).unwrap();
                    let argb = c.to_argb_u32();
                    if bounds.contains_point(x, y) {
                        if argb != bg_u32 {
                            lit += 1;
                            if c.r > 235 && c.g > 235 && c.b > 235 {
                                has_bright = true;
                            } else if c.r < 32 && c.g < 32 && c.b < 32 {
                                has_dark = true;
                            } else {
                                has_aa_or_shadow = true;
                            }
                        }
                    } else {
                        assert_eq!(
                            argb, bg_u32,
                            "cursor {shape:?} at {scale}% painted outside cursor_bounds at ({x},{y})"
                        );
                    }
                }
            }
            assert!(
                lit > prev_lit,
                "expected more cursor pixels at higher HiDPI scale {scale}% for {shape:?}"
            );
            prev_lit = lit;
            assert!(has_bright, "missing white fill for {shape:?}@{scale}%");
            assert!(has_dark, "missing dark outline for {shape:?}@{scale}%");
            assert!(
                has_aa_or_shadow,
                "missing AA edge / drop shadow pixels for {shape:?}@{scale}%"
            );

            if scale == 100 {
                shape_hashes.insert(fnv1a_u32s(surf.pixels()));
            }
        }
    }
    assert_eq!(
        shape_hashes.len(),
        shapes.len(),
        "all 8 cursor shapes must be visually distinct"
    );
}

// ---------------------------------------------------------------------------
// 3. Q16 Animations: Easings, Tweens & Critically Damped Springs
// ---------------------------------------------------------------------------

#[test]
fn q16_easings_and_lerp_are_exact_monotonic_and_clamped() {
    for curve in [ease_out_cubic, ease_in_out_cubic, ease_out_quad] {
        assert_eq!(curve(-500), 0);
        assert_eq!(curve(0), 0);
        assert_eq!(curve(Q16_ONE), Q16_ONE);
        assert_eq!(curve(Q16_ONE + 500), Q16_ONE);

        let mut prev = 0;
        for step in 0..=256 {
            let t = (step * Q16_ONE) / 256;
            let v = curve(t);
            assert!(
                v >= prev && v <= Q16_ONE,
                "non-monotonic easing at t={t}: {v} < {prev}"
            );
            prev = v;
        }
    }

    assert_eq!(ease_out_cubic(Q16_ONE / 2), 57_344); // 0.875
    assert_eq!(ease_in_out_cubic(Q16_ONE / 2), Q16_ONE / 2); // 0.500
    assert_eq!(ease_out_quad(Q16_ONE / 2), 49_152); // 0.750

    // Symmetry check for ease_in_out_cubic.
    for step in 1..64 {
        let t = (step * Q16_ONE) / 64;
        let sum = ease_in_out_cubic(t) + ease_in_out_cubic(Q16_ONE - t);
        assert!(
            (sum - Q16_ONE).abs() <= 2,
            "asymmetric ease_in_out_cubic at t={t}: sum={sum}"
        );
    }

    assert_eq!(lerp_q16(10, 110, 0), 10);
    assert_eq!(lerp_q16(10, 110, Q16_ONE / 2), 60);
    assert_eq!(lerp_q16(10, 110, Q16_ONE), 110);
    assert_eq!(lerp_q16(200, -100, Q16_ONE / 2), 50);
    assert_eq!(lerp_q16(200, -100, Q16_ONE), -100);
}

#[test]
fn tween_progresses_monotonically_and_honors_reduced_motion() {
    let mut tw = Tween::new(0);
    assert!(!tw.active);
    assert!(!tw.step(10));

    // Ascending tween.
    tw.start(0, 320, 100, 20, false);
    assert!(tw.active);
    assert_eq!(tw.current_val, 0);

    let mut prev = 0;
    for tick in 101..120 {
        assert!(tw.step(tick));
        assert!(tw.active);
        assert!(tw.current_val >= prev && tw.current_val <= 320);
        prev = tw.current_val;
    }
    // Exact settle on final tick.
    assert!(tw.step(120));
    assert!(!tw.active);
    assert_eq!(tw.current_val, 320);
    assert!(!tw.step(121));

    // Descending tween with reduced_motion == true settles instantaneously.
    tw.start(320, -40, 200, 25, true);
    assert!(!tw.active);
    assert_eq!(tw.current_val, -40);
    assert!(!tw.step(201));
}

#[test]
fn spring1d_critically_damped_converges_without_overshoot_or_jitter() {
    // Positive move from rest: strictly monotonic, zero overshoot.
    let mut spring = Spring1D::new(0);
    spring.set_target(400, false);
    assert!(spring.is_active());

    let mut prev_q16 = spring.value_q16();
    let mut ticks = 0u32;
    while spring.step(1) {
        ticks += 1;
        let cur = spring.value_q16();
        assert!(
            cur >= prev_q16,
            "spring regressed on tick {ticks}: {cur} < {prev_q16}"
        );
        assert!(
            cur <= 400i64 << 16,
            "critically damped spring overshot target on tick {ticks}: {cur}"
        );
        prev_q16 = cur;
        assert!(ticks < 200, "spring failed to converge promptly");
    }
    assert!(!spring.is_active());
    assert_eq!(spring.value(), 400);
    assert!(!spring.step(1), "settled spring must exhibit zero jitter");

    // Negative move from rest: strictly descending, zero undershoot.
    spring.set_target(-150, false);
    let mut prev_q16 = spring.value_q16();
    let mut neg_ticks = 0u32;
    while spring.step(1) {
        neg_ticks += 1;
        let cur = spring.value_q16();
        assert!(cur <= prev_q16);
        assert!(cur >= -150i64 << 16);
        prev_q16 = cur;
        assert!(neg_ticks < 200);
    }
    assert_eq!(spring.value(), -150);

    // Reduced motion snaps instantaneously.
    spring.set_target(999, true);
    assert!(!spring.is_active());
    assert_eq!(spring.value(), 999);
    assert!(!spring.step(1));

    // Huge dt_ticks must remain unconditionally stable and converge cleanly.
    spring.set_target(-5_000, false);
    assert!(spring.step(1_000_000));
    assert!(!spring.is_active());
    assert_eq!(spring.value(), -5_000);
}

// ---------------------------------------------------------------------------
// 4. Synthetic Font Weights & Vertical Centering in GlyphAtlas / TypographyEngine
// ---------------------------------------------------------------------------

#[cfg(feature = "bundled-fonts")]
#[test]
fn synthetic_font_weights_dilate_cleanly_and_cache_separately() {
    assert_eq!(DEFAULT_ATLAS_CAPACITY, 2048);

    let sans = TtfFont::parse(glyph_atlas::BUNDLED_SANS_TTF).expect("parse sans");
    let mut atlas = GlyphAtlas::new(DEFAULT_ATLAS_CAPACITY);
    for ch in ['A', 'H', 'R', 'g', 'e', 'ñ'] {
        let gid = sans.glyph_id(ch);
        let reg = atlas
            .get_or_rasterize_weighted(FontFamily::Sans, &sans, gid, 16, FontWeight::Regular)
            .expect("regular")
            .clone();
        let med = atlas
            .get_or_rasterize_weighted(FontFamily::Sans, &sans, gid, 16, FontWeight::Medium)
            .expect("medium")
            .clone();
        let semi = atlas
            .get_or_rasterize_weighted(FontFamily::Sans, &sans, gid, 16, FontWeight::SemiBold)
            .expect("semibold")
            .clone();
        let bold = atlas
            .get_or_rasterize_weighted(FontFamily::Sans, &sans, gid, 16, FontWeight::Bold)
            .expect("bold")
            .clone();

        assert_eq!(med.width, reg.width + 1, "Medium must widen '{ch}' by 1px");
        assert_eq!(
            semi.width,
            reg.width + 1,
            "SemiBold must widen '{ch}' by 1px"
        );
        assert_eq!(bold.width, reg.width + 1, "Bold must widen '{ch}' by 1px");
        assert_eq!(med.height, reg.height);
        assert_eq!(semi.height, reg.height);
        assert_eq!(bold.height, reg.height);

        let sum_reg: u32 = reg.alpha.iter().map(|&a| u32::from(a)).sum();
        let sum_med: u32 = med.alpha.iter().map(|&a| u32::from(a)).sum();
        let sum_semi: u32 = semi.alpha.iter().map(|&a| u32::from(a)).sum();
        let sum_bold: u32 = bold.alpha.iter().map(|&a| u32::from(a)).sum();
        assert!(
            sum_reg < sum_med && sum_med < sum_semi && sum_semi < sum_bold,
            "expected monotonic weight alpha sum for '{ch}': reg={sum_reg}, med={sum_med}, semi={sum_semi}, bold={sum_bold}"
        );
    }

    // Re-fetching all 4 weights for 'H' must hit the cache with zero extra misses.
    let misses_before = atlas.misses();
    let hits_before = atlas.hits();
    let gid_h = sans.glyph_id('H');
    for w in [
        FontWeight::Regular,
        FontWeight::Medium,
        FontWeight::SemiBold,
        FontWeight::Bold,
    ] {
        assert!(
            atlas
                .get_or_rasterize_weighted(FontFamily::Sans, &sans, gid_h, 16, w)
                .is_some()
        );
    }
    assert_eq!(atlas.misses(), misses_before);
    assert_eq!(atlas.hits(), hits_before + 4);
}

#[cfg(feature = "bundled-fonts")]
#[test]
fn typography_engine_weighted_draw_measure_and_vertical_center() {
    let mut engine = TypographyEngine::new();
    assert_eq!(engine.stats().capacity, 2048);

    let text = "Aurora Forge 2026";
    let mut s_reg = Surface::new(260, 40, Color::BLACK);
    let mut s_legacy = Surface::new(260, 40, Color::BLACK);
    let mut s_med = Surface::new(260, 40, Color::BLACK);
    let mut s_semi = Surface::new(260, 40, Color::BLACK);
    let mut s_bold = Surface::new(260, 40, Color::BLACK);

    let st_legacy = engine.draw_text(
        &mut s_legacy,
        FontFamily::Sans,
        14,
        8,
        8,
        Color::WHITE,
        text,
        None,
    );
    let st_reg = engine.draw_text_weighted(
        &mut s_reg,
        FontFamily::Sans,
        FontWeight::Regular,
        14,
        8,
        8,
        text,
        Color::WHITE,
        None,
    );
    let st_med = engine.draw_text_weighted(
        &mut s_med,
        FontFamily::Sans,
        FontWeight::Medium,
        14,
        8,
        8,
        text,
        Color::WHITE,
        None,
    );
    let st_semi = engine.draw_text_weighted(
        &mut s_semi,
        FontFamily::Sans,
        FontWeight::SemiBold,
        14,
        8,
        8,
        text,
        Color::WHITE,
        None,
    );
    let st_bold = engine.draw_text_weighted(
        &mut s_bold,
        FontFamily::Sans,
        FontWeight::Bold,
        14,
        8,
        8,
        text,
        Color::WHITE,
        None,
    );

    // 100% backwards-compatible Regular rendering.
    assert_eq!(st_legacy, st_reg);
    assert_eq!(s_legacy.pixels(), s_reg.pixels());

    // Measure and draw widths agree across all 4 weights.
    assert_eq!(
        engine.measure_text_weighted(FontFamily::Sans, FontWeight::Regular, 14, text),
        (st_reg.width, st_reg.height)
    );
    assert_eq!(
        engine.measure_text_weighted(FontFamily::Sans, FontWeight::Medium, 14, text),
        (st_med.width, st_med.height)
    );
    assert_eq!(
        engine.measure_text_weighted(FontFamily::Sans, FontWeight::SemiBold, 14, text),
        (st_semi.width, st_semi.height)
    );
    assert_eq!(
        engine.measure_text_weighted(FontFamily::Sans, FontWeight::Bold, 14, text),
        (st_bold.width, st_bold.height)
    );
    assert!(st_bold.width > st_reg.width);

    // Monospace keeps exact fixed-cell width even in Bold.
    let (mono_reg_w, _) =
        engine.measure_text_weighted(FontFamily::Mono, FontWeight::Regular, 13, "RusticOS");
    let (mono_bold_w, _) =
        engine.measure_text_weighted(FontFamily::Mono, FontWeight::Bold, 13, "RusticOS");
    assert_eq!(mono_reg_w, 64);
    assert_eq!(mono_bold_w, 64);

    // Vertical centering places capital glyph 'H' optically centered inside a button box.
    for (rect_y, rect_h, px) in [(10u32, 32u32, 13u32), (20, 48, 20), (4, 12, 16)] {
        let top_y = engine.vertical_center_y(FontFamily::Sans, px, rect_y, rect_h);
        assert!(top_y >= rect_y && top_y <= rect_y + rect_h);
    }

    let mut box_surf = Surface::new(80, 60, Color::BLACK);
    let rect_y = 10u32;
    let rect_h = 36u32;
    let top_y = engine.vertical_center_y(FontFamily::Sans, 16, rect_y, rect_h);
    let _ = engine.draw_text_weighted(
        &mut box_surf,
        FontFamily::Sans,
        FontWeight::Medium,
        16,
        12,
        top_y as i32,
        "HHHH",
        Color::WHITE,
        None,
    );
    let mut min_y = u32::MAX;
    let mut max_y = 0u32;
    for y in 0..60u32 {
        for x in 0..80u32 {
            if box_surf.get_pixel(x as i32, y as i32).unwrap().r > 32 {
                min_y = min_y.min(y);
                max_y = max_y.max(y);
            }
        }
    }
    assert!(min_y >= rect_y && max_y < rect_y + rect_h);
    let top_margin = (min_y - rect_y) as i32;
    let bot_margin = ((rect_y + rect_h - 1) - max_y) as i32;
    assert!(
        (top_margin - bot_margin).abs() <= 2,
        "capital ink not optically centered: top_margin={top_margin}, bot_margin={bot_margin}"
    );
}

// ---------------------------------------------------------------------------
// 5. Damage-Clipped CursorSaveUnder, Clipped Blit & Damage Union Helpers
// ---------------------------------------------------------------------------

#[test]
fn cursor_save_under_restores_background_bit_for_bit_across_moves_and_edges() {
    let mut surf = Surface::new(160, 120, Color::BLACK);
    for y in 0..120i32 {
        for x in 0..160i32 {
            let c = Color::rgb(
                ((x * 2 + y) & 0xFF) as u8,
                ((y * 3 + 40) & 0xFF) as u8,
                (((x ^ y) * 5) & 0xFF) as u8,
            );
            surf.set_pixel(x, y, c);
        }
    }
    let original = surf.pixels().to_vec();

    let mut save = CursorSaveUnder::new();
    assert_eq!(save.saved_rect(), None);
    assert_eq!(save.restore(&mut surf), None);

    let moves = [
        (40, 40, CursorShape::Arrow, 100u32),
        (72, 55, CursorShape::Hand, 125),
        (110, 60, CursorShape::ResizeEW, 150),
        (0, 0, CursorShape::Arrow, 100),    // top-left clipped edge
        (158, 118, CursorShape::Move, 200), // bottom-right clipped edge
        (80, 60, CursorShape::Text, 175),
    ];

    for &(x, y, shape, scale) in &moves {
        let dirty = save.save_and_draw(&mut surf, x, y, shape, scale);
        assert!(!dirty.is_empty());
        assert_eq!(save.saved_rect(), Some(dirty));

        // Verify zero pixels outside `dirty` changed compared to `original`.
        for py in 0..120i32 {
            for px in 0..160i32 {
                let idx = (py as usize) * 160 + (px as usize);
                if !dirty.contains_point(px, py) {
                    assert_eq!(
                        surf.pixels()[idx],
                        original[idx],
                        "cursor save_and_draw modified pixel outside dirty rect at ({px},{py})"
                    );
                }
            }
        }
        assert_ne!(surf.pixels(), original.as_slice());

        // Restore must bring the surface back bit-for-bit identically.
        let restored = save.restore(&mut surf);
        assert_eq!(restored, Some(dirty));
        assert_eq!(surf.pixels(), original.as_slice());
    }

    // Calling save_and_draw twice without explicit restore must still leave zero ghosts.
    let _r1 = save.save_and_draw(&mut surf, 30, 30, CursorShape::Arrow, 100);
    let _r2 = save.save_and_draw(&mut surf, 110, 80, CursorShape::ResizeNWSE, 150);
    let _ = save.restore(&mut surf);
    assert_eq!(surf.pixels(), original.as_slice());

    // Completely off-screen pointer is a clean empty no-op.
    let empty = save.save_and_draw(&mut surf, 500, 500, CursorShape::Arrow, 100);
    assert!(empty.is_empty());
    assert_eq!(surf.pixels(), original.as_slice());
}

#[test]
fn blit_surface_clipped_and_damage_union_behave_accurately() {
    let mut dst = Surface::new(64, 64, Color::DESKTOP_BG);
    let mut src = Surface::new(32, 32, Color::WHITE);
    // Make top-left quadrant translucent red and bottom-right transparent.
    src.fill_rect(Rect::new(0, 0, 16, 16), Color::rgba(255, 0, 0, 128));
    src.fill_rect(Rect::new(16, 16, 16, 16), Color::TRANSPARENT);

    let clip = Rect::new(20, 20, 16, 16);
    blit_surface_clipped(&mut dst, &src, 12, 12, clip);

    let bg = Color::DESKTOP_BG.to_argb_u32();
    let mut touched_inside = 0usize;
    for y in 0..64i32 {
        for x in 0..64i32 {
            let px = dst.get_pixel(x, y).unwrap().to_argb_u32();
            if clip.contains_point(x, y) {
                if px != bg {
                    touched_inside += 1;
                }
            } else {
                assert_eq!(
                    px, bg,
                    "blit_surface_clipped leaked outside clip at ({x},{y})"
                );
            }
        }
    }
    assert!(touched_inside > 0);
    // Out-of-bounds unsigned dst coords safely no-op.
    let dst_bounds = dst.bounds();
    blit_surface_clipped(&mut dst, &src, u32::MAX, 0, dst_bounds);

    // damage_union & rect_intersects_damage checks.
    assert_eq!(damage_union(&[]), None);
    assert_eq!(
        damage_union(&[Rect::new(5, 5, 0, 10), Rect::new(1, 1, 8, 0)]),
        None
    );
    let r1 = Rect::new(10, 20, 30, 40);
    let r2 = Rect::new(50, 10, 20, 20);
    let u = damage_union(&[Rect::default(), r1, r2]).expect("union");
    assert_eq!(u, Rect::new(10, 10, 60, 50));
    assert!(rect_intersects_damage(Rect::new(35, 35, 10, 10), &[r1, r2]));
    assert!(!rect_intersects_damage(
        Rect::new(200, 200, 10, 10),
        &[r1, r2]
    ));
}
