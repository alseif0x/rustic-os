// SPDX-License-Identifier: Apache-2.0
//! Behavior and accuracy tests for M90 Wave 1A v5 2D graphics primitives:
//! SWAR color math, AA SDF vector shapes, Bayer-dithered gradients & Aurora Forge wallpapers,
//! adaptive 2-pass frosted glass blur, and cached elevation drop shadows.

use rustic_ui::blur::{
    CachedBlurWallpaper, adaptive_blur_scale, box_blur_rgba_2pass, frosted_glass_panel,
};
use rustic_ui::color::{Color, blend_argb_over_opaque};
use rustic_ui::draw::{
    blit_rounded, draw_line_aa, fill_circle, fill_hexagon, fill_rounded_rect,
    fill_rounded_rect_clipped, fill_rounded_rect_corners, stroke_rounded_rect,
};
use rustic_ui::gradient::{
    GradientDir, GradientStop, LinearGradient, RadialGradient, WallpaperPreset, blend_radial_glow,
    fill_linear_gradient, fill_radial_gradient, render_wallpaper,
};
use rustic_ui::shadow::{ShadowCache, ShadowElevation, draw_drop_shadow};
use rustic_ui::{Rect, Surface};

fn exact_blend_channel(s: u8, d: u8, a: u8) -> u8 {
    let sa = a as u32;
    ((s as u32 * sa + d as u32 * (255 - sa) + 127) / 255) as u8
}

#[test]
fn swar_blend_over_opaque_exact_edges_and_accuracy() {
    // Edge cases: a == 0 -> opaque dst, a == 255 -> src.
    for &(sr, sg, sb, dr, dg, db) in &[
        (0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF),
        (0xFF, 0x80, 0x11, 0x12, 0x34, 0x56),
        (0xAB, 0xCD, 0xEF, 0x10, 0x20, 0x30),
        (0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F),
    ] {
        let dst = Color::rgb(dr, dg, db).to_argb_u32();
        let src_zero = Color::rgba(sr, sg, sb, 0).to_argb_u32();
        let src_full = Color::rgba(sr, sg, sb, 255).to_argb_u32();
        assert_eq!(blend_argb_over_opaque(src_zero, dst), dst);
        assert_eq!(blend_argb_over_opaque(src_full, dst), src_full);
    }

    // Verify <= 1 LSB error (in fact exact 0 LSB) across dense sample of all 256 alpha values.
    let samples: [u8; 9] = [0, 1, 17, 64, 127, 128, 191, 254, 255];
    for a in 0u8..=255 {
        for &s in &samples {
            for &d in &samples {
                let src = Color::rgba(s, 255 - s, s ^ 0x55, a).to_argb_u32();
                let dst = Color::rgb(d, 255 - d, d ^ 0xAA).to_argb_u32();
                let out = Color::from_argb_u32(blend_argb_over_opaque(src, dst));
                assert_eq!(out.a, 255);
                let er = exact_blend_channel(s, d, a);
                let eg = exact_blend_channel(255 - s, 255 - d, a);
                let eb = exact_blend_channel(s ^ 0x55, d ^ 0xAA, a);
                assert!(out.r.abs_diff(er) <= 1, "r mismatch at a={a}, s={s}, d={d}");
                assert!(out.g.abs_diff(eg) <= 1, "g mismatch at a={a}, s={s}, d={d}");
                assert!(out.b.abs_diff(eb) <= 1, "b mismatch at a={a}, s={s}, d={d}");
            }
        }
    }

    // Color::blend_over matches blend_over_opaque for opaque dst and preserves translucent dst math.
    let fg = Color::rgba(0xE0, 0x60, 0x20, 140);
    let bg_opaque = Color::rgb(0x14, 0x1C, 0x28);
    assert_eq!(fg.blend_over(bg_opaque), fg.blend_over_opaque(bg_opaque));

    let bg_semi = Color::rgba(0x20, 0x40, 0x80, 128);
    let blended_semi = fg.blend_over(bg_semi);
    assert!(blended_semi.a > 180 && blended_semi.a < 255);
}

#[test]
fn color_with_alpha_lerp_darken_lighten() {
    let base = Color::rgba(0x40, 0x80, 0xC0, 200);
    assert_eq!(base.with_alpha(42), Color::rgba(0x40, 0x80, 0xC0, 42));

    let other = Color::rgba(0xC0, 0x40, 0x00, 100);
    assert_eq!(base.lerp(other, 0), base);
    assert_eq!(base.lerp(other, 255), other);
    let mid = base.lerp(other, 128);
    assert!(mid.r.abs_diff(0x80) <= 1);
    assert!(mid.g.abs_diff(0x60) <= 1);
    assert!(mid.b.abs_diff(0x60) <= 1);
    assert!(mid.a.abs_diff(150) <= 1);

    assert_eq!(base.darken(0), base);
    assert_eq!(base.darken(255), Color::rgba(0, 0, 0, 200));
    let half_dark = base.darken(128);
    assert!(half_dark.r < base.r && half_dark.g < base.g && half_dark.b < base.b);
    assert_eq!(half_dark.a, 200);

    assert_eq!(base.lighten(0), base);
    assert_eq!(base.lighten(255), Color::rgba(255, 255, 255, 200));
    let half_light = base.lighten(128);
    assert!(half_light.r > base.r && half_light.g > base.g && half_light.b > base.b);
    assert_eq!(half_light.a, 200);
}

#[test]
fn rounded_rect_uniform_per_corner_and_clipping() {
    let bg = Color::rgb(10, 10, 10);
    let fg = Color::rgb(240, 120, 40);

    // Uniform radius: outer corner pixel untouched, interior solid, AA transition on corner arc.
    let mut surf = Surface::new(80, 60, bg);
    let rect = Rect::new(10, 10, 60, 40);
    fill_rounded_rect(&mut surf, rect, 12, fg);
    assert_eq!(surf.get_pixel(10, 10), Some(bg));
    assert_eq!(surf.get_pixel(69, 10), Some(bg));
    assert_eq!(surf.get_pixel(10, 49), Some(bg));
    assert_eq!(surf.get_pixel(69, 49), Some(bg));
    assert_eq!(surf.get_pixel(40, 30), Some(fg));
    assert_eq!(surf.get_pixel(10, 28), Some(fg)); // flat left edge between corners
    assert_eq!(surf.get_pixel(40, 10), Some(fg)); // flat top edge between corners

    // Check anti-aliased intermediate pixels exist inside the top-left 12x12 corner box.
    let mut aa_count = 0usize;
    for y in 10..22 {
        for x in 10..22 {
            let c = surf.get_pixel(x, y).unwrap();
            if c != bg && c != fg {
                aa_count += 1;
            }
        }
    }
    assert!(
        aa_count >= 6,
        "expected smooth AA corner pixels, found {aa_count}"
    );

    // Per-corner radii [0, 0, 12, 12]: sharp top corners, rounded bottom corners!
    let mut max_win = Surface::new(80, 60, bg);
    let max_bounds = max_win.bounds();
    fill_rounded_rect_corners(&mut max_win, rect, [0, 0, 12, 12], fg, max_bounds);
    assert_eq!(max_win.get_pixel(10, 10), Some(fg)); // sharp top-left
    assert_eq!(max_win.get_pixel(69, 10), Some(fg)); // sharp top-right
    assert_eq!(max_win.get_pixel(10, 49), Some(bg)); // rounded bottom-left
    assert_eq!(max_win.get_pixel(69, 49), Some(bg)); // rounded bottom-right

    // Clipping prevents writes outside clip rect.
    let mut clipped = Surface::new(80, 60, bg);
    let clip = Rect::new(20, 15, 30, 20);
    fill_rounded_rect_clipped(&mut clipped, rect, 10, fg, clip);
    assert_eq!(clipped.get_pixel(15, 25), Some(bg));
    assert_eq!(clipped.get_pixel(55, 25), Some(bg));
    assert_eq!(clipped.get_pixel(35, 25), Some(fg));
}

#[test]
fn stroke_rounded_rect_circle_line_and_hexagon() {
    let bg = Color::rgb(12, 16, 24);
    let accent = Color::rgb(255, 200, 80);

    // Stroke rounded rect leaves interior untouched and paints borders + AA corners.
    let mut surf = Surface::new(80, 80, bg);
    let rect = Rect::new(10, 10, 60, 50);
    let sb = surf.bounds();
    stroke_rounded_rect(&mut surf, rect, 12, 2, accent, sb);
    assert_eq!(surf.get_pixel(40, 35), Some(bg)); // hollow center
    assert_eq!(surf.get_pixel(40, 10), Some(accent)); // top border
    assert_eq!(surf.get_pixel(40, 59), Some(accent)); // bottom border
    assert_eq!(surf.get_pixel(10, 35), Some(accent)); // left border
    assert_eq!(surf.get_pixel(69, 35), Some(accent)); // right border
    assert_eq!(surf.get_pixel(10, 10), Some(bg)); // outside rounded corner

    // Circle: 4-way symmetry, solid interior, AA rim, clip honored.
    let mut csurf = Surface::new(64, 64, bg);
    fill_circle(&mut csurf, 32, 32, 16, accent, Rect::new(0, 0, 48, 64));
    assert_eq!(csurf.get_pixel(32, 32), Some(accent));
    assert_eq!(csurf.get_pixel(32, 16), csurf.get_pixel(32, 48));
    assert_eq!(csurf.get_pixel(16, 32), csurf.get_pixel(32, 16));
    assert_eq!(csurf.get_pixel(48, 32), Some(bg)); // clipped at x == 48
    let rim = csurf.get_pixel(32, 16).unwrap();
    assert!(rim != bg && rim != accent, "expected AA circle rim pixel");

    // AA diagonal line produces endpoints and intermediate AA coverage.
    let mut lsurf = Surface::new(64, 64, bg);
    let lb = lsurf.bounds();
    draw_line_aa(&mut lsurf, 5, 5, 50, 22, accent, lb);
    assert_eq!(lsurf.get_pixel(5, 5), Some(accent));
    assert_eq!(lsurf.get_pixel(50, 22), Some(accent));
    let mut line_aa = 0usize;
    for y in 4..25 {
        for x in 5..51 {
            let p = lsurf.get_pixel(x, y).unwrap();
            if p != bg && p != accent {
                line_aa += 1;
            }
        }
    }
    assert!(
        line_aa >= 10,
        "expected Xiaolin Wu AA pixels along diagonal"
    );

    // Hexagon: center solid, pointy top/bottom vertices reach +-radius, flat sides at inradius.
    let mut hsurf = Surface::new(80, 80, bg);
    let hb = hsurf.bounds();
    fill_hexagon(&mut hsurf, 40, 40, 20, accent, hb);
    assert_eq!(hsurf.get_pixel(40, 40), Some(accent));
    assert_eq!(hsurf.get_pixel(40, 21), Some(accent)); // near top vertex
    assert_eq!(hsurf.get_pixel(40, 59), Some(accent)); // near bottom vertex
    assert_eq!(hsurf.get_pixel(40, 18), Some(bg)); // outside top vertex
    // Pointy-top inradius for R=20 is 17.32 -> x=40+19 is strictly outside!
    assert_eq!(hsurf.get_pixel(59, 40), Some(bg));
    assert_eq!(hsurf.get_pixel(21, 40), Some(bg));
    // Horizontal and vertical symmetry.
    assert_eq!(hsurf.get_pixel(40 + 17, 40), hsurf.get_pixel(40 - 17, 40));
    assert_eq!(hsurf.get_pixel(40, 20), hsurf.get_pixel(40, 60));
}

#[test]
fn blit_rounded_clips_client_corners_without_artifacts() {
    let bg = Color::rgb(20, 24, 32);
    let fg = Color::rgb(90, 180, 250);
    let mut dst = Surface::new(100, 80, bg);
    let src = Surface::new(60, 40, fg);

    // Maximized/docked style: sharp top corners, 12px rounded bottom corners.
    let db = dst.bounds();
    blit_rounded(&mut dst, &src, 20, 20, [0, 0, 12, 12], db);
    assert_eq!(dst.get_pixel(20, 20), Some(fg)); // top-left preserved
    assert_eq!(dst.get_pixel(79, 20), Some(fg)); // top-right preserved
    assert_eq!(dst.get_pixel(50, 40), Some(fg)); // interior preserved
    assert_eq!(dst.get_pixel(20, 59), Some(bg)); // bottom-left masked
    assert_eq!(dst.get_pixel(79, 59), Some(bg)); // bottom-right masked

    // Verify clip rect is enforced.
    let mut dst2 = Surface::new(100, 80, bg);
    blit_rounded(&mut dst2, &src, 20, 20, [10; 4], Rect::new(30, 25, 30, 20));
    assert_eq!(dst2.get_pixel(25, 35), Some(bg));
    assert_eq!(dst2.get_pixel(65, 35), Some(bg));
    assert_eq!(dst2.get_pixel(45, 35), Some(fg));
}

#[test]
fn linear_radial_gradients_bayer_dither_and_wallpapers() {
    // 4-stop horizontal gradient + rounded clipping.
    let mut surf = Surface::new(128, 32, Color::BLACK);
    let grad = LinearGradient::new(
        GradientDir::Horizontal,
        &[
            GradientStop::new(0, Color::rgb(10, 12, 18)),
            GradientStop::new(85, Color::rgb(20, 26, 38)),
            GradientStop::new(170, Color::rgb(40, 60, 90)),
            GradientStop::new(255, Color::rgb(220, 110, 50)),
        ],
    );
    let sb = surf.bounds();
    fill_linear_gradient(&mut surf, Rect::new(0, 0, 128, 32), &grad, 8, sb);
    assert_eq!(surf.get_pixel(0, 0), Some(Color::BLACK)); // rounded corner masked
    let left = surf.get_pixel(4, 16).unwrap();
    let right = surf.get_pixel(124, 16).unwrap();
    assert!(right.r > left.r + 150);

    // 4x4 Bayer dithering on subtle dark obsidian gradient eliminates flat stepping artifacts:
    // within a transition column, adjacent rows/columns alternate smoothly between adjacent levels.
    let mut dark = Surface::new(256, 16, Color::BLACK);
    let subtle = LinearGradient::two_stop(
        GradientDir::Horizontal,
        Color::rgb(11, 14, 20),
        Color::rgb(20, 25, 35),
    );
    let dark_b = dark.bounds();
    fill_linear_gradient(&mut dark, dark_b, &subtle, 0, dark_b);
    let mut dithered_cols = 0usize;
    for x in 4..252 {
        let mut min_r = 255u8;
        let mut max_r = 0u8;
        for y in 0..4 {
            let r = dark.get_pixel(x, y).unwrap().r;
            min_r = min_r.min(r);
            max_r = max_r.max(r);
        }
        assert!(max_r - min_r <= 1, "dither spread must stay within 1 LSB");
        if max_r > min_r {
            dithered_cols += 1;
        }
    }
    assert!(
        dithered_cols >= 120,
        "expected Bayer ordered dithering across dark gradient, got {dithered_cols} columns"
    );

    // Radial glow peaks at center and fades to 0 outside radii.
    let mut gsurf = Surface::new(100, 100, Color::rgb(10, 10, 10));
    let gb = gsurf.bounds();
    blend_radial_glow(
        &mut gsurf,
        50,
        50,
        30,
        25,
        Color::rgba(255, 120, 40, 160),
        gb,
    );
    let center = gsurf.get_pixel(50, 50).unwrap();
    let mid = gsurf.get_pixel(65, 50).unwrap();
    let outside = gsurf.get_pixel(90, 50).unwrap();
    assert!(center.r > mid.r && mid.r > outside.r);
    assert_eq!(outside, Color::rgb(10, 10, 10));

    // RadialGradient fill.
    let mut rsurf = Surface::new(64, 64, Color::BLACK);
    let rg = RadialGradient::new(
        32,
        32,
        28,
        28,
        Color::rgb(255, 255, 255),
        Color::rgb(20, 30, 50),
    );
    let rb = rsurf.bounds();
    fill_radial_gradient(&mut rsurf, rb, &rg, 0, rb);
    assert!(rsurf.get_pixel(32, 32).unwrap().r > 240);
    assert!(rsurf.get_pixel(2, 2).unwrap().r < 40);

    // All 4 Aurora Forge wallpaper presets render distinct rich palettes at arbitrary resolutions.
    let presets = [
        WallpaperPreset::EmberDusk,
        WallpaperPreset::NordicFjord,
        WallpaperPreset::AlabasterDawn,
        WallpaperPreset::MonolithCarbon,
    ];
    let mut hashes = [0u64; 4];
    for (idx, &preset) in presets.iter().enumerate() {
        let mut wp = Surface::new(160, 100, Color::BLACK);
        render_wallpaper(&mut wp, preset);
        let cap = wp.capture_region(wp.bounds(), Color::BLACK).unwrap();
        assert!(
            cap.distinct_colors > 40,
            "wallpaper {preset:?} looks too flat"
        );
        hashes[idx] = cap.fnv1a_hash;
        if preset == WallpaperPreset::AlabasterDawn {
            assert!(wp.get_pixel(80, 50).unwrap().r > 200);
        } else {
            assert!(wp.get_pixel(80, 50).unwrap().r < 120);
        }
    }
    for i in 0..hashes.len() {
        for j in (i + 1)..hashes.len() {
            assert_ne!(
                hashes[i], hashes[j],
                "wallpaper presets must be visually distinct"
            );
        }
    }
}

#[test]
fn adaptive_blur_box_blur_cached_wallpaper_and_frosted_panel() {
    // Adaptive resolution-independent blur scale.
    assert_eq!(adaptive_blur_scale(1024), 2);
    assert_eq!(adaptive_blur_scale(1280), 2);
    assert_eq!(adaptive_blur_scale(1920), 2);
    assert_eq!(adaptive_blur_scale(1921), 4);
    assert_eq!(adaptive_blur_scale(2560), 4);
    assert_eq!(adaptive_blur_scale(3840), 4);

    // 2-pass sliding-window box blur preserves uniform colors with zero border darkening.
    let solid = Color::rgb(77, 133, 211).to_argb_u32();
    let mut uniform = vec![solid; 48 * 36];
    box_blur_rgba_2pass(&mut uniform, 48, 36, 5);
    assert!(uniform.iter().all(|&p| p == solid));

    // Box blur strongly softens high-contrast split edge.
    let mut split = vec![0u32; 40 * 20];
    for y in 0..20 {
        for x in 0..40 {
            split[y * 40 + x] = if x < 20 { 0xFF00_0000 } else { 0xFFFF_FFFF };
        }
    }
    box_blur_rgba_2pass(&mut split, 40, 20, 4);
    let at_edge = Color::from_argb_u32(split[10 * 40 + 20]).r;
    assert!(
        (100..=170).contains(&at_edge),
        "expected softened edge, got {at_edge}"
    );

    // CachedBlurWallpaper at 1080p scale=2 and >1920 scale=4.
    let mut wp = Surface::new(160, 100, Color::BLACK);
    render_wallpaper(&mut wp, WallpaperPreset::EmberDusk);
    let cached = CachedBlurWallpaper::build_from_wallpaper(&wp, 12);
    assert_eq!(cached.scale(), 2);
    assert_eq!(cached.width(), 80);
    assert_eq!(cached.height(), 50);

    let mut frame = wp.clone();
    let fb = frame.bounds();
    let dock = Rect::new(20, 60, 120, 28);
    cached.blit_glass_region(
        &mut frame,
        dock,
        [10; 4],
        Color::rgba(20, 26, 36, 140),
        Color::rgba(255, 255, 255, 90),
        fb,
    );
    // Corner pixel outside rounded dock stays identical to wallpaper; top rim is brighter than body.
    assert_eq!(frame.get_pixel(20, 60), wp.get_pixel(20, 60));
    let rim_px = frame.get_pixel(80, 60).unwrap();
    let body_px = frame.get_pixel(80, 74).unwrap();
    assert!(rim_px.r > body_px.r && rim_px.g > body_px.g && rim_px.b > body_px.b);

    // 4K-width scale check (minimal height so test runs instantaneously).
    let wp4k = Surface::new(3840, 8, Color::rgb(40, 60, 90));
    let cached4k = CachedBlurWallpaper::build_from_wallpaper(&wp4k, 16);
    assert_eq!(cached4k.scale(), 4);
    assert_eq!(cached4k.width(), 960);

    // Live frosted_glass_panel blurs contrasting stripe underneath and adds border + specular rim.
    let mut live = Surface::new(120, 100, Color::rgb(16, 20, 28));
    live.fill_rect(Rect::new(40, 0, 20, 100), Color::rgb(240, 90, 40));
    let panel = Rect::new(20, 20, 80, 60);
    let live_b = live.bounds();
    frosted_glass_panel(
        &mut live,
        panel,
        [10; 4],
        Color::rgba(14, 18, 26, 110),
        Color::rgba(255, 255, 255, 50),
        Color::rgba(255, 255, 255, 90),
        live_b,
    );
    // Outside panel corner remains untouched.
    assert_eq!(live.get_pixel(20, 20), Some(Color::rgb(16, 20, 28)));
    // Stripe light bleeds softly sideways inside the frosted glass panel!
    let bled = live.get_pixel(36, 50).unwrap();
    let far = live.get_pixel(90, 50).unwrap();
    assert!(
        bled.r > far.r + 10,
        "expected blurred orange bleed inside frosted glass"
    );
    // Top specular rim is clearly brighter than row directly below it.
    let top_rim = live.get_pixel(80, 20).unwrap();
    let inside = live.get_pixel(80, 30).unwrap();
    assert!(top_rim.b > inside.b);
}

#[test]
fn drop_shadow_skips_occluded_interior_and_scales_by_elevation() {
    let bg = Color::rgb(220, 224, 232);
    let sentinel = Color::rgb(180, 190, 205);
    let win_rect = Rect::new(50, 40, 100, 70);

    // Elevation tiers increase monotonically in blur, offset, and peak opacity.
    let (b_card, _, oy_card, a_card) = ShadowElevation::Card.params();
    let (b_win, _, oy_win, a_win) = ShadowElevation::Window.params();
    let (b_act, _, oy_act, a_act) = ShadowElevation::ActiveWindow.params();
    let (b_flt, _, oy_flt, a_flt) = ShadowElevation::Floating.params();
    assert!(b_card < b_win && b_win < b_act && b_act < b_flt);
    assert!(oy_card < oy_win && oy_win < oy_act && oy_act < oy_flt);
    assert!(a_card < a_win && a_win < a_act && a_act < a_flt);

    // Compact cache size check.
    let cache = ShadowCache::new(12, ShadowElevation::ActiveWindow);
    assert!(cache.quadrant().len() <= 4096);
    assert_eq!(cache.edge_strip().len(), cache.quad_size() as usize);

    // Paint shadow around window filled with sentinel color: interior MUST stay untouched!
    let mut surf = Surface::new(220, 180, bg);
    let sb = surf.bounds();
    surf.fill_rect(win_rect, sentinel);
    draw_drop_shadow(&mut surf, win_rect, 12, ShadowElevation::ActiveWindow, sb);

    // Occluded window core must be 100% untouched.
    for y in (win_rect.y + 12)..(win_rect.bottom() - 12) {
        for x in win_rect.x..win_rect.right() {
            assert_eq!(
                surf.get_pixel(x, y),
                Some(sentinel),
                "shadow must skip occluded interior at ({x}, {y})"
            );
        }
    }

    // Pixels directly below the window are darkened significantly more than pixels far away,
    // and more than pixels above (because offset_y > 0).
    let below_near = surf.get_pixel(100, win_rect.bottom() + 4).unwrap();
    let below_far = surf.get_pixel(100, win_rect.bottom() + 18).unwrap();
    let above_near = surf.get_pixel(100, win_rect.y - 4).unwrap();
    let outside_all = surf.get_pixel(5, 5).unwrap();
    assert_eq!(outside_all, bg);
    assert!(
        below_near.r < bg.r - 30,
        "expected visible drop shadow below window"
    );
    assert!(
        below_near.r < below_far.r,
        "shadow should decay smoothly outward"
    );
    assert!(
        below_near.r < above_near.r,
        "positive offset_y should cast deeper bottom shadow"
    );

    // Clip rect prevents shadow pixels from escaping clip bounds.
    let mut clipped = Surface::new(220, 180, bg);
    let clip = Rect::new(0, 0, 100, 180);
    cache.draw(&mut clipped, win_rect, clip);
    assert_eq!(clipped.get_pixel(120, win_rect.bottom() + 4), Some(bg));
    assert!(clipped.get_pixel(80, win_rect.bottom() + 4).unwrap().r < bg.r - 30);
}

#[test]
fn dual_layer_scaled_shadow_2x_hidpi_and_128px_corner_radius() {
    let bg = Color::rgb(230, 232, 236);
    let win_rect = Rect::new(100, 90, 140, 100);

    // Corner radius cache supports up to 128px for 2x HiDPI rounded pills/cards.
    let big_r = ShadowCache::new(128, ShadowElevation::Floating);
    assert_eq!(big_r.corner_radius(), 128);
    assert_eq!(
        ShadowCache::new(200, ShadowElevation::Floating).corner_radius(),
        128
    );

    // `new_scaled` clamps 0 -> 1 and scales blur, offset, and spread by 2x at display_scale == 2.
    assert_eq!(
        ShadowCache::new_scaled(12, ShadowElevation::Window, 0).display_scale(),
        1
    );
    let s1 = ShadowCache::new_scaled(12, ShadowElevation::ActiveWindow, 1);
    let s2 = ShadowCache::new_scaled(24, ShadowElevation::ActiveWindow, 2);
    assert_eq!(s1.display_scale(), 1);
    assert_eq!(s2.display_scale(), 2);
    assert!(s2.quad_size() > s1.quad_size());

    // Scaled 2x shadow stays strictly inside `expand_bounds_scaled(rect, 2)` and skips interior.
    let bounds_2x = ShadowElevation::ActiveWindow.expand_bounds_scaled(win_rect, 2);
    let bounds_1x = ShadowElevation::ActiveWindow.expand_bounds(win_rect);
    assert!(bounds_2x.w > bounds_1x.w && bounds_2x.h > bounds_1x.h);

    let mut surf = Surface::new(360, 320, bg);
    let sentinel = Color::rgb(175, 185, 198);
    surf.fill_rect(win_rect, sentinel);
    let sb = surf.bounds();
    s2.draw(&mut surf, win_rect, sb);

    for y in 0..320i32 {
        for x in 0..360i32 {
            let px = surf.get_pixel(x, y).unwrap();
            if !bounds_2x.contains_point(x, y) {
                assert_eq!(
                    px, bg,
                    "2x scaled shadow leaked outside expand_bounds_scaled at ({x}, {y})"
                );
            }
        }
    }
    for y in (win_rect.y + 24)..(win_rect.bottom() - 24) {
        for x in win_rect.x..win_rect.right() {
            assert_eq!(
                surf.get_pixel(x, y),
                Some(sentinel),
                "2x shadow must skip occluded interior at ({x}, {y})"
            );
        }
    }

    // Immediate contact zone directly under bottom edge is darker than mid-skirt and far-skirt.
    let contact = surf.get_pixel(170, win_rect.bottom() + 2).unwrap();
    let mid = surf.get_pixel(170, win_rect.bottom() + 22).unwrap();
    let far = surf.get_pixel(170, win_rect.bottom() + 56).unwrap();
    assert!(contact.r < mid.r && mid.r < far.r && far.r < bg.r);
}
