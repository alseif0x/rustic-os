// SPDX-License-Identifier: Apache-2.0
//! Unit tests for M91 Wave 1A: Aurora Forge v5 shell theme palette, Proposal A ("Forge Capsules")
//! rounded window chrome geometry/rendering, and 8-edge/4-corner resize hit-testing.

use rustic_ui::compositor::ThemePack;
use rustic_ui::{
    AccentPreset, ChromeButton, Color, CursorShape, IconAtlas, IconId, Rect, ResizeEdge,
    SemanticTree, ShadowCache, ShadowElevation, ShellConfig, ShellLayoutMode, ShellPalette,
    Surface, ThemeMode, TopBarMode, TypographyEngine, WIN_FLAG_FRAMELESS, WIN_FLAG_FULLSCREEN,
    WIN_FLAG_OVERLAY, WallpaperPreset, Window, WindowChrome, WindowControlsSide, WindowCornerMode,
    dp, render_v5_window, render_v5_window_with_mode, v5_window_radii,
};

fn luma(c: Color) -> f64 {
    0.299 * f64::from(c.r) + 0.587 * f64::from(c.g) + 0.114 * f64::from(c.b)
}

fn srgb_channel(v: u8) -> f64 {
    let s = f64::from(v) / 255.0;
    if s <= 0.03928 {
        s / 12.92
    } else {
        ((s + 0.055) / 1.055).powf(2.4)
    }
}

fn contrast_ratio(a: Color, b: Color) -> f64 {
    let la = 0.2126 * srgb_channel(a.r) + 0.7152 * srgb_channel(a.g) + 0.0722 * srgb_channel(a.b);
    let lb = 0.2126 * srgb_channel(b.r) + 0.7152 * srgb_channel(b.g) + 0.0722 * srgb_channel(b.b);
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

fn make_window(title: &str, bounds: Rect, flags: u8, client_fill: Option<Color>) -> Window {
    let client_rect = if (flags & (WIN_FLAG_FRAMELESS | WIN_FLAG_FULLSCREEN)) != 0 {
        bounds
    } else {
        WindowChrome::v5_client_rect(bounds, 100)
    };
    let client_surface = client_fill.map(|c| Surface::new(client_rect.w, client_rect.h, c));
    Window {
        id: 1,
        owner_pid: 42,
        title: title.into(),
        bounds,
        visible: true,
        active: true,
        workspace: 0,
        restore_bounds: None,
        flags,
        tree: SemanticTree::for_window(title, client_rect),
        client_surface,
    }
}

#[test]
fn shell_config_pack_unpack_lossless_and_invalid_rejected() {
    let def = ShellConfig::default();
    assert_eq!(def.accent, AccentPreset::DeepinAzure);
    assert_eq!(def.wallpaper, WallpaperPreset::NordicFjord);
    assert_eq!(def.layout_mode, ShellLayoutMode::FloatingDock);
    assert_eq!(def.top_bar_mode, TopBarMode::Adaptive);
    assert_eq!(def.controls_side, WindowControlsSide::Right);
    assert_eq!(def.theme_pack, ThemePack::Obsidian);
    assert_eq!(ShellConfig::unpack_u64(def.pack_u64()), Some(def));

    let wallpapers = [
        WallpaperPreset::EmberDusk,
        WallpaperPreset::NordicFjord,
        WallpaperPreset::AlabasterDawn,
        WallpaperPreset::MonolithCarbon,
    ];
    let mut count = 0usize;
    for accent in AccentPreset::ALL {
        for (wi, &wallpaper) in wallpapers.iter().enumerate() {
            for layout_mode in ShellLayoutMode::ALL {
                for top_bar_mode in TopBarMode::ALL {
                    for controls_side in WindowControlsSide::ALL {
                        for theme_pack in ThemePack::ALL {
                            let cfg = ShellConfig {
                                accent,
                                wallpaper,
                                layout_mode,
                                top_bar_mode,
                                controls_side,
                                theme_pack,
                            };
                            let packed = cfg.pack_u64();
                            assert_eq!((packed & 0xFF) as u8, accent as u8);
                            assert_eq!(((packed >> 8) & 0xFF) as u8, wi as u8);
                            assert_eq!(((packed >> 16) & 0xFF) as u8, layout_mode as u8);
                            assert_eq!(((packed >> 24) & 0xFF) as u8, top_bar_mode as u8);
                            assert_eq!(((packed >> 32) & 0xFF) as u8, controls_side as u8);
                            assert_eq!(((packed >> 40) & 0xFF) as u8, theme_pack as u8);
                            assert_eq!(ShellConfig::unpack_u64(packed), Some(cfg));
                            count += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(count, 5 * 4 * 2 * 3 * 2 * 5);

    // Invalid discriminants in any lane must return None.
    assert_eq!(ShellConfig::unpack_u64(5), None);
    assert_eq!(ShellConfig::unpack_u64(4 << 8), None);
    assert_eq!(ShellConfig::unpack_u64(2 << 16), None);
    assert_eq!(ShellConfig::unpack_u64(3 << 24), None);
    assert_eq!(ShellConfig::unpack_u64(2 << 32), None);
    assert_eq!(ShellConfig::unpack_u64(5 << 40), None);
    assert_eq!(ShellConfig::unpack_u64(1 << 48), None);
    assert_eq!(ShellConfig::unpack_u64(u64::MAX), None);

    // Enum decoders validate exact bounds.
    assert_eq!(AccentPreset::from_u8(4), Some(AccentPreset::Graphite));
    assert_eq!(AccentPreset::from_u8(5), None);
    assert_eq!(ShellLayoutMode::from_u8(2), None);
    assert_eq!(TopBarMode::from_u8(3), None);
    assert_eq!(WindowControlsSide::from_u8(2), None);
    assert_eq!(ThemePack::from_u8(4), Some(ThemePack::Nord));
    assert_eq!(ThemePack::from_u8(5), None);
}

#[test]
fn shell_palette_dark_light_high_contrast_and_dp_scaling() {
    // Exact v6 preset RGB verification (synced with rustic_sdk::ui_kit::tokens::AccentKind).
    assert_eq!(
        AccentPreset::EmberCopper.primary(true),
        Color::rgb(0xE9, 0x54, 0x20)
    );
    assert_eq!(
        AccentPreset::EmberCopper.hover(true),
        Color::rgb(0xF4, 0x6D, 0x3B)
    );
    assert_eq!(
        AccentPreset::EmberCopper.primary(false),
        Color::rgb(0xD0, 0x48, 0x18)
    );
    assert_eq!(
        AccentPreset::EmberCopper.hover(false),
        Color::rgb(0xE9, 0x54, 0x20)
    );
    assert_eq!(
        AccentPreset::DeepinAzure.primary(true),
        Color::rgb(0x35, 0x84, 0xE4)
    );
    assert_eq!(
        AccentPreset::DeepinAzure.hover(true),
        Color::rgb(0x52, 0x9B, 0xF0)
    );
    assert_eq!(
        AccentPreset::EmeraldMoss.primary(true),
        Color::rgb(0x2E, 0xC2, 0x7E)
    );
    assert_eq!(
        AccentPreset::EmeraldMoss.hover(true),
        Color::rgb(0x4C, 0xD6, 0x95)
    );
    assert_eq!(
        AccentPreset::Amethyst.primary(true),
        Color::rgb(0x91, 0x41, 0xAC)
    );
    assert_eq!(
        AccentPreset::Amethyst.hover(true),
        Color::rgb(0xA9, 0x5C, 0xC4)
    );
    assert_eq!(
        AccentPreset::Graphite.primary(true),
        Color::rgb(0x77, 0x88, 0x99)
    );
    assert_eq!(
        AccentPreset::Graphite.hover(true),
        Color::rgb(0x92, 0xA3, 0xB4)
    );
    for preset in AccentPreset::ALL {
        assert!(preset.subtle_tint(true).a > 0 && preset.subtle_tint(true).a < 128);
        assert!(preset.subtle_tint(false).a > 0 && preset.subtle_tint(false).a < 128);
    }

    let dark = ShellPalette::new(ThemeMode::Dark, AccentPreset::EmberCopper, false);
    let dark_azure = ShellPalette::new(ThemeMode::Dark, AccentPreset::DeepinAzure, false);
    let light = ShellPalette::new(ThemeMode::Light, AccentPreset::EmberCopper, false);
    let hc_dark = ShellPalette::new(ThemeMode::Dark, AccentPreset::EmberCopper, true);
    let hc_light = ShellPalette::new(ThemeMode::Light, AccentPreset::EmberCopper, true);

    assert!(!dark.is_light());
    assert!(light.is_light());
    assert!(!hc_dark.is_light());
    assert!(hc_light.is_light());

    // Zero-neon invariant: active window border is calm neutral hairline, NOT accent-lerped.
    assert_eq!(dark.border_active, dark_azure.border_active);
    assert_eq!(dark.border_active, Color::rgb(0x3E, 0x3E, 0x46));
    assert_eq!(dark.window_bg, Color::rgb(0x1E, 0x1E, 0x22));
    assert_eq!(dark.title_active, Color::rgb(0x26, 0x26, 0x2B));

    // Light Mode (`Alabaster`) uses crisp paper #FAFAFB / #EBEBED, NEVER dark navy.
    assert_eq!(light.window_bg, Color::rgb(0xFA, 0xFA, 0xFB));
    assert_eq!(light.title_active, Color::rgb(0xEB, 0xEB, 0xED));
    assert!(luma(light.canvas_bg) > 220.0);
    assert!(luma(light.title_inactive) > 225.0);
    assert!(luma(light.text_primary) < 40.0);

    // Dark Mode (`Obsidian`) uses neutral graphite surfaces and crisp light text.
    assert!(luma(dark.canvas_bg) < 30.0);
    assert!(luma(dark.window_bg) < 40.0);
    assert!(luma(dark.title_active) < 50.0);
    assert!(luma(dark.text_primary) > 230.0);

    // Curated global ThemePacks produce distinct tonal surfaces.
    let tokyo = ShellPalette::for_pack(ThemePack::TokyoNight, AccentPreset::DeepinAzure, false);
    let cat = ShellPalette::for_pack(ThemePack::CatppuccinMocha, AccentPreset::Amethyst, false);
    let nord = ShellPalette::for_pack(ThemePack::Nord, AccentPreset::EmberCopper, false);
    assert_eq!(tokyo.window_bg, Color::rgb(0x1A, 0x1B, 0x26));
    assert_eq!(cat.window_bg, Color::rgb(0x1E, 0x1E, 0x2E));
    assert_eq!(nord.window_bg, Color::rgb(0x2E, 0x34, 0x40));

    // Distinct palettes and WCAG AA/AAA text contrast across all modes.
    assert_ne!(dark, light);
    assert_ne!(dark, hc_dark);
    assert_ne!(light, hc_light);
    assert!(contrast_ratio(dark.text_primary, dark.window_bg) >= 12.0);
    assert!(contrast_ratio(dark.text_primary, dark.title_active) >= 10.0);
    assert!(contrast_ratio(light.text_primary, light.window_bg) >= 14.0);
    assert!(contrast_ratio(light.text_primary, light.title_active) >= 12.0);
    assert!(contrast_ratio(hc_dark.text_primary, hc_dark.window_bg) >= 18.0);
    assert!(contrast_ratio(hc_light.text_primary, hc_light.window_bg) >= 18.0);

    for pal in [dark, light, hc_dark, hc_light] {
        assert_eq!(pal.capsule_close_hover, Color::rgb(0xE1, 0x49, 0x49));
    }

    // HiDPI dp() rounding and clamping.
    assert_eq!(dp(0, 100), 0);
    assert_eq!(dp(0, 200), 0);
    assert_eq!(dp(1, 100), 1);
    assert_eq!(dp(34, 100), 34);
    assert_eq!(dp(34, 150), 51);
    assert_eq!(dp(34, 200), 68);
    assert_eq!(dp(12, 125), 15);
    assert_eq!(dp(26, 50), 26); // scale clamped >= 100
    assert_eq!(dp(26, 300), 52); // scale clamped <= 200
}

#[test]
fn forge_capsules_layout_hit_testing_and_zero_title_overlap_across_hidpi() {
    let bounds = Rect::new(80, 40, 640, 420);

    for scale in [100u32, 150, 200] {
        let bar = WindowChrome::v5_title_bar_rect(bounds, scale);
        assert_eq!(bar.h, dp(34, scale));
        assert_eq!(bar.x, bounds.x);
        assert_eq!(bar.y, bounds.y);
        assert_eq!(bar.w, bounds.w);

        let exp_w = dp(26, scale);
        let exp_h = dp(22, scale);
        let exp_gap = dp(4, scale) as i32;
        let exp_pad = dp(8, scale) as i32;

        // Right controls: left-to-right [Minimize, Maximize, Close].
        let right_btns = WindowChrome::v5_button_rects(bounds, WindowControlsSide::Right, scale);
        assert_eq!(
            right_btns.map(|(b, _)| b),
            [
                ChromeButton::Minimize,
                ChromeButton::Maximize,
                ChromeButton::Close
            ]
        );
        let (min_r, max_r, close_r) = (right_btns[0].1, right_btns[1].1, right_btns[2].1);
        assert_eq!((min_r.w, min_r.h), (exp_w, exp_h));
        assert_eq!((max_r.w, max_r.h), (exp_w, exp_h));
        assert_eq!((close_r.w, close_r.h), (exp_w, exp_h));
        assert_eq!(bar.right() - close_r.right(), exp_pad);
        assert_eq!(close_r.x - max_r.right(), exp_gap);
        assert_eq!(max_r.x - min_r.right(), exp_gap);
        assert_eq!(min_r.y - bar.y, (bar.h - exp_h) as i32 / 2);

        // Left controls: mirrored left-to-right [Close, Minimize, Maximize].
        let left_btns = WindowChrome::v5_button_rects(bounds, WindowControlsSide::Left, scale);
        assert_eq!(
            left_btns.map(|(b, _)| b),
            [
                ChromeButton::Close,
                ChromeButton::Minimize,
                ChromeButton::Maximize
            ]
        );
        let (l_close, l_min, l_max) = (left_btns[0].1, left_btns[1].1, left_btns[2].1);
        assert_eq!(l_close.x - bar.x, exp_pad);
        assert_eq!(l_min.x - l_close.right(), exp_gap);
        assert_eq!(l_max.x - l_min.right(), exp_gap);

        // Hit-testing every button center and verifying zero overlap with title content & resize edges.
        for side in WindowControlsSide::ALL {
            let btns = WindowChrome::v5_button_rects(bounds, side, scale);
            let title_content = WindowChrome::v5_title_content_rect(bounds, side, scale);
            assert!(!title_content.is_empty());

            for (btn, rect) in btns {
                assert!(title_content.intersect(rect).is_none());
                let cx = rect.x + (rect.w / 2) as i32;
                let cy = rect.y + (rect.h / 2) as i32;
                assert_eq!(
                    WindowChrome::v5_hit_button(bounds, cx, cy, side, scale),
                    Some(btn)
                );
                // Corners of every Forge Capsule must never trigger resize hit-zones!
                assert_eq!(
                    WindowChrome::v5_hit_resize_edge(bounds, rect.x, rect.y, scale),
                    None
                );
                assert_eq!(
                    WindowChrome::v5_hit_resize_edge(
                        bounds,
                        rect.right() - 1,
                        rect.bottom() - 1,
                        scale
                    ),
                    None
                );
            }
            // Gap between buttons returns None.
            let gap_x = btns[0].1.right();
            let gap_y = btns[0].1.y + (btns[0].1.h / 2) as i32;
            assert_eq!(
                WindowChrome::v5_hit_button(bounds, gap_x, gap_y, side, scale),
                None
            );
            // Center of title area returns None for buttons.
            assert_eq!(
                WindowChrome::v5_hit_button(
                    bounds,
                    title_content.x + (title_content.w / 2) as i32,
                    title_content.y + (title_content.h / 2) as i32,
                    side,
                    scale
                ),
                None
            );
        }

        // Left-side controls shift title content cleanly to the right of all 3 capsules.
        let rc = WindowChrome::v5_title_content_rect(bounds, WindowControlsSide::Right, scale);
        let lc = WindowChrome::v5_title_content_rect(bounds, WindowControlsSide::Left, scale);
        assert!(lc.x > rc.x);
        assert!(lc.x > l_max.right());
        assert!(rc.right() < min_r.x);
    }
}

#[test]
fn resize_edges_all_eight_zones_cursor_shapes_and_app_icons() {
    assert_eq!(ResizeEdge::East.cursor_shape(), CursorShape::ResizeEW);
    assert_eq!(ResizeEdge::West.cursor_shape(), CursorShape::ResizeEW);
    assert_eq!(ResizeEdge::North.cursor_shape(), CursorShape::ResizeNS);
    assert_eq!(ResizeEdge::South.cursor_shape(), CursorShape::ResizeNS);
    assert_eq!(
        ResizeEdge::NorthWest.cursor_shape(),
        CursorShape::ResizeNWSE
    );
    assert_eq!(
        ResizeEdge::SouthEast.cursor_shape(),
        CursorShape::ResizeNWSE
    );
    assert_eq!(
        ResizeEdge::NorthEast.cursor_shape(),
        CursorShape::ResizeNESW
    );
    assert_eq!(
        ResizeEdge::SouthWest.cursor_shape(),
        CursorShape::ResizeNESW
    );

    let b = Rect::new(100, 60, 500, 360);
    for scale in [100u32, 150, 200] {
        let e = dp(WindowChrome::V5_RESIZE_EDGE_PX as u32, scale) as i32;
        let c = dp((WindowChrome::V5_RESIZE_EDGE_PX as u32) * 2, scale) as i32;
        let mid_x = b.x + (b.w / 2) as i32;
        let mid_y = b.y + (b.h / 2) as i32;
        let r1 = b.right() - 1;
        let b1 = b.bottom() - 1;

        // 4 straight edges.
        assert_eq!(
            WindowChrome::v5_hit_resize_edge(b, mid_x, b.y + 1, scale),
            Some(ResizeEdge::North)
        );
        assert_eq!(
            WindowChrome::v5_hit_resize_edge(b, mid_x, b1 - 1, scale),
            Some(ResizeEdge::South)
        );
        assert_eq!(
            WindowChrome::v5_hit_resize_edge(b, b.x + 1, mid_y, scale),
            Some(ResizeEdge::West)
        );
        assert_eq!(
            WindowChrome::v5_hit_resize_edge(b, r1 - 1, mid_y, scale),
            Some(ResizeEdge::East)
        );

        // 4 corners at exact corner vertex AND along 12dp extended corner arms (Windows 11 feel).
        assert_eq!(
            WindowChrome::v5_hit_resize_edge(b, b.x, b.y, scale),
            Some(ResizeEdge::NorthWest)
        );
        assert_eq!(
            WindowChrome::v5_hit_resize_edge(b, b.x + c - 1, b.y + 1, scale),
            Some(ResizeEdge::NorthWest)
        );
        assert_eq!(
            WindowChrome::v5_hit_resize_edge(b, b.x + 1, b.y + c - 1, scale),
            Some(ResizeEdge::NorthWest)
        );
        assert_eq!(
            WindowChrome::v5_hit_resize_edge(b, r1, b.y, scale),
            Some(ResizeEdge::NorthEast)
        );
        assert_eq!(
            WindowChrome::v5_hit_resize_edge(b, r1 - (c - 1), b.y + 1, scale),
            Some(ResizeEdge::NorthEast)
        );
        assert_eq!(
            WindowChrome::v5_hit_resize_edge(b, b.x, b1, scale),
            Some(ResizeEdge::SouthWest)
        );
        assert_eq!(
            WindowChrome::v5_hit_resize_edge(b, b.x + 1, b1 - (c - 1), scale),
            Some(ResizeEdge::SouthWest)
        );
        assert_eq!(
            WindowChrome::v5_hit_resize_edge(b, r1, b1, scale),
            Some(ResizeEdge::SouthEast)
        );
        assert_eq!(
            WindowChrome::v5_hit_resize_edge(b, r1 - (c - 1), b1 - 1, scale),
            Some(ResizeEdge::SouthEast)
        );

        // Just past corner arm reverts to straight edge.
        assert_eq!(
            WindowChrome::v5_hit_resize_edge(b, b.x + c + 2, b.y + 1, scale),
            Some(ResizeEdge::North)
        );
        assert_eq!(
            WindowChrome::v5_hit_resize_edge(b, b.x + 1, b.y + c + 2, scale),
            Some(ResizeEdge::West)
        );

        // Interior and out-of-bounds return None.
        assert_eq!(
            WindowChrome::v5_hit_resize_edge(b, b.x + e + 2, b.y + e + 2, scale),
            None
        );
        assert_eq!(
            WindowChrome::v5_hit_resize_edge(b, mid_x, mid_y, scale),
            None
        );
        assert_eq!(
            WindowChrome::v5_hit_resize_edge(b, b.x - 1, b.y, scale),
            None
        );
        assert_eq!(
            WindowChrome::v5_hit_resize_edge(b, b.right(), mid_y, scale),
            None
        );
    }

    // RusticOS app window titles map to crisp SDF icons.
    let cases = [
        ("Files", IconId::Files),
        ("RusticOS Terminal", IconId::Terminal),
        ("Browser - docs", IconId::Browser),
        ("App Store", IconId::Store),
        ("Settings", IconId::Settings),
        ("AI Copilot", IconId::Copilot),
        ("AI", IconId::Copilot),
        ("Agents", IconId::ShieldCheck),
        ("Agent Guard", IconId::ShieldCheck),
        ("Editor", IconId::Editor),
        ("SysMon", IconId::SysMon),
        ("System Monitor", IconId::SysMon),
        ("HwDiag", IconId::HwDiag),
        ("RBus Inspector", IconId::Inspector),
        ("Image Viewer", IconId::Viewer),
        ("Install RusticOS", IconId::Installer),
        ("Login", IconId::Login),
        ("Spotlight", IconId::Search),
        ("Unknown Custom Window", IconId::HexLogo),
    ];
    for (title, expected) in cases {
        assert_eq!(WindowChrome::app_icon_for_title(title), expected, "{title}");
    }
}

#[test]
fn render_v5_windows_floating_maximized_overlay_fullscreen_dark_and_light() {
    let mut typo = TypographyEngine::new();
    let mut icons = IconAtlas::new();
    let mut shadow = ShadowCache::new(12, ShadowElevation::Window);

    for mode in [ThemeMode::Dark, ThemeMode::Light] {
        let palette = ShellPalette::new(mode, AccentPreset::EmberCopper, false);
        let client_color = if mode == ThemeMode::Dark {
            Color::rgb(0x1E, 0x29, 0x3B)
        } else {
            Color::rgb(0xFC, 0xFD, 0xFF)
        };

        // 1. Floating active window with hovered Close capsule on Right and then Left.
        for side in WindowControlsSide::ALL {
            let mut surf = Surface::new(640, 400, palette.canvas_bg);
            let bounds = Rect::new(80, 60, 420, 260);
            let win = make_window("Terminal", bounds, 0, Some(client_color));
            let clip = surf.bounds();
            render_v5_window(
                &mut surf,
                &mut typo,
                &mut icons,
                &mut shadow,
                &palette,
                &win,
                true,
                false,
                side,
                Some(ChromeButton::Close),
                100,
                clip,
            );

            // Drop shadow darkens canvas right below the floating window.
            let below = surf.get_pixel(bounds.x + 120, bounds.bottom() + 4).unwrap();
            assert_ne!(below, palette.canvas_bg);
            assert!(luma(below) < luma(palette.canvas_bg) || palette.canvas_bg == Color::BLACK);

            // Outer rounded top-left corner vertex (80, 60) must NOT be header fill.
            let corner_px = surf.get_pixel(bounds.x, bounds.y).unwrap();
            assert_ne!(corner_px, palette.title_active);
            assert_ne!(corner_px, palette.border_active);

            // Outer rounded bottom-left corner vertex must NOT leak square client_color.
            let bl_px = surf.get_pixel(bounds.x, bounds.bottom() - 1).unwrap();
            assert_ne!(bl_px, client_color);

            // Top border edge at center gets exact border_active.
            assert_eq!(
                surf.get_pixel(bounds.x + 210, bounds.y),
                Some(palette.border_active)
            );
            // Interior active header strip renders subtle vertical gradient (lighter top -> deeper bottom)
            // distinctly separated from flat inactive matte.
            let clear_x = if side == WindowControlsSide::Right {
                bounds.x + 260
            } else {
                bounds.right() - 40
            };
            let hdr_top = surf.get_pixel(clear_x, bounds.y + 4).unwrap();
            let hdr_bot = surf.get_pixel(clear_x, bounds.y + 28).unwrap();
            assert!(
                luma(hdr_top) > luma(hdr_bot),
                "active titlebar must render top-to-bottom vertical sheen"
            );
            assert_ne!(hdr_top, palette.title_inactive);
            // Client interior gets exact client_color.
            assert_eq!(
                surf.get_pixel(bounds.x + 200, bounds.y + 140),
                Some(client_color)
            );

            // Hovered Close capsule contains #E14949 crimson pixels and white glyph pixels.
            let close_rect = WindowChrome::v5_button_rects(bounds, side, 100)
                .into_iter()
                .find(|(b, _)| *b == ChromeButton::Close)
                .unwrap()
                .1;
            assert_eq!(
                surf.get_pixel(close_rect.x + 2, close_rect.y + 2),
                Some(palette.capsule_close_hover)
            );
            let mut has_white_glyph = false;
            for py in close_rect.y..close_rect.bottom() {
                for px in close_rect.x..close_rect.right() {
                    let c = surf.get_pixel(px, py).unwrap();
                    if c.r > 240 && c.g > 240 && c.b > 240 {
                        has_white_glyph = true;
                    }
                }
            }
            assert!(
                has_white_glyph,
                "hovered Close capsule must draw white x glyph"
            );
        }

        // 2. Maximized window: 0px top corners (square fill matching left/right), zero drop shadow.
        let mut max_surf = Surface::new(640, 400, palette.canvas_bg);
        let max_bounds = Rect::new(0, 0, 640, 360);
        let max_win = make_window("Browser", max_bounds, 0, Some(client_color));
        let max_clip = max_surf.bounds();
        render_v5_window(
            &mut max_surf,
            &mut typo,
            &mut icons,
            &mut shadow,
            &palette,
            &max_win,
            true,
            true,
            WindowControlsSide::Right,
            None,
            100,
            max_clip,
        );
        let max_tl = max_surf.get_pixel(0, 0).unwrap();
        let max_tr = max_surf.get_pixel(639, 0).unwrap();
        assert_eq!(max_tl, max_tr);
        assert_ne!(max_tl, palette.canvas_bg);
        // Below maximized window remains pure canvas_bg (no drop shadow).
        assert_eq!(max_surf.get_pixel(320, 365), Some(palette.canvas_bg));

        // 3. Top-snapped window: square top corners, 12dp rounded bottom corners [0, 0, 12, 12].
        assert_eq!(
            v5_window_radii(0, WindowCornerMode::TopSnapped, 100),
            [0, 0, 12, 12]
        );
        let mut snap_surf = Surface::new(640, 400, palette.canvas_bg);
        let snap_bounds = Rect::new(0, 0, 320, 340);
        let snap_win = make_window("Files", snap_bounds, 0, Some(client_color));
        let snap_clip = snap_surf.bounds();
        render_v5_window_with_mode(
            &mut snap_surf,
            &mut typo,
            &mut icons,
            &mut shadow,
            &palette,
            &snap_win,
            true,
            WindowCornerMode::TopSnapped,
            WindowControlsSide::Right,
            Some(ChromeButton::Maximize),
            100,
            snap_clip,
        );
        assert_eq!(snap_surf.get_pixel(0, 0), Some(palette.border_active));
        assert_eq!(snap_surf.get_pixel(0, 339), Some(palette.canvas_bg));

        // 4. Frameless overlay (e.g. Spotlight): 10dp rounded, floating shadow, 1px hairline border, no titlebar.
        let mut ov_surf = Surface::new(640, 400, palette.canvas_bg);
        let ov_bounds = Rect::new(140, 90, 360, 200);
        let ov_fill = Color::rgb(0x28, 0x34, 0x48);
        let ov_win = make_window(
            "Spotlight",
            ov_bounds,
            WIN_FLAG_FRAMELESS | WIN_FLAG_OVERLAY,
            Some(ov_fill),
        );
        let ov_clip = ov_surf.bounds();
        render_v5_window(
            &mut ov_surf,
            &mut typo,
            &mut icons,
            &mut shadow,
            &palette,
            &ov_win,
            true,
            false,
            WindowControlsSide::Right,
            None,
            100,
            ov_clip,
        );
        // Floating shadow below overlay.
        assert_ne!(
            ov_surf.get_pixel(ov_bounds.x + 180, ov_bounds.bottom() + 6),
            Some(palette.canvas_bg)
        );
        // 16dp outer corner is NOT ov_fill; top-center 1px hairline border is border_active.
        assert_ne!(ov_surf.get_pixel(ov_bounds.x, ov_bounds.y), Some(ov_fill));
        assert_eq!(
            ov_surf.get_pixel(ov_bounds.x + 180, ov_bounds.y),
            Some(palette.border_active)
        );
        // Where a titlebar would be (y + 10) is pure client ov_fill, not title_active.
        assert_eq!(
            ov_surf.get_pixel(ov_bounds.x + 180, ov_bounds.y + 10),
            Some(ov_fill)
        );

        // 5. Fullscreen window (e.g. Login Screen): 100% edge-to-edge blit, zero border/titlebar/shadow.
        let mut fs_surf = Surface::new(640, 400, palette.canvas_bg);
        let fs_fill = Color::rgb(0x16, 0x24, 0x38);
        let fs_win = make_window(
            "Login",
            Rect::new(0, 0, 640, 400),
            WIN_FLAG_FULLSCREEN,
            Some(fs_fill),
        );
        let fs_clip = fs_surf.bounds();
        render_v5_window(
            &mut fs_surf,
            &mut typo,
            &mut icons,
            &mut shadow,
            &palette,
            &fs_win,
            true,
            false,
            WindowControlsSide::Right,
            None,
            100,
            fs_clip,
        );
        for (px, py) in [(0, 0), (639, 0), (0, 399), (639, 399), (320, 200)] {
            assert_eq!(fs_surf.get_pixel(px, py), Some(fs_fill));
        }

        // 6. Inactive floating window uses muted capsules, title_inactive, and lighter Window shadow.
        let mut act_surf = Surface::new(640, 400, palette.canvas_bg);
        let mut inact_surf = Surface::new(640, 400, palette.canvas_bg);
        let b = Rect::new(80, 60, 420, 260);
        let w = make_window("Files", b, 0, Some(client_color));
        let full = act_surf.bounds();
        render_v5_window(
            &mut act_surf,
            &mut typo,
            &mut icons,
            &mut shadow,
            &palette,
            &w,
            true,
            false,
            WindowControlsSide::Right,
            None,
            100,
            full,
        );
        render_v5_window(
            &mut inact_surf,
            &mut typo,
            &mut icons,
            &mut shadow,
            &palette,
            &w,
            false,
            false,
            WindowControlsSide::Right,
            None,
            100,
            full,
        );
        assert_eq!(
            inact_surf.get_pixel(b.x + 260, b.y + 12),
            Some(palette.title_inactive)
        );
        assert_eq!(
            inact_surf.get_pixel(b.x + 210, b.y),
            Some(palette.border_inactive)
        );
        let act_sh = act_surf.get_pixel(b.x + 200, b.bottom() + 4).unwrap();
        let inact_sh = inact_surf.get_pixel(b.x + 200, b.bottom() + 4).unwrap();
        assert!(luma(act_sh) <= luma(inact_sh));
    }

    // 6. Edge-case stress: inactive window, negative origin, oversized client, HiDPI 200%, empty clip.
    let hc = ShellPalette::new(ThemeMode::Dark, AccentPreset::DeepinAzure, true);
    let mut edge_surf = Surface::new(320, 240, hc.canvas_bg);
    let mut win = make_window("Settings", Rect::new(-40, -10, 300, 200), 0, None);
    win.client_surface = Some(Surface::new(400, 300, Color::rgb(0x20, 0x24, 0x2C)));
    let edge_clip = edge_surf.bounds();
    render_v5_window(
        &mut edge_surf,
        &mut typo,
        &mut icons,
        &mut shadow,
        &hc,
        &win,
        false,
        false,
        WindowControlsSide::Left,
        Some(ChromeButton::Minimize),
        200,
        edge_clip,
    );
    render_v5_window(
        &mut edge_surf,
        &mut typo,
        &mut icons,
        &mut shadow,
        &hc,
        &win,
        false,
        false,
        WindowControlsSide::Right,
        None,
        150,
        Rect::new(0, 0, 0, 0),
    );
}
