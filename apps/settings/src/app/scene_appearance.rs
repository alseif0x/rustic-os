// SPDX-License-Identifier: Apache-2.0
//! Interactive Aurora Forge v5 Appearance Studio tab for RusticOS Settings.

use alloc::vec::Vec;
use rustic_sdk::{
    rbus::Value,
    ui_kit::{
        AccentKind, FAMILY_SANS, GRADIENT_DIAGONAL, WEIGHT_BOLD, WEIGHT_MEDIUM, center_text_y,
    },
};

use super::scene::{begin_settings_shell, choice_style, finish_settings_shell, fit_line};
use super::*;

pub(super) fn build_appearance_scene(
    state: &SettingsState,
    w: u64,
    h: u64,
) -> (Vec<Value>, Vec<Value>) {
    let (mut sb, pal, lay) = begin_settings_shell(state, w, h, "Appearance Studio");
    let x = lay.main_x;
    let cw = lay.main_w;
    let inner_x = x + 12;
    let inner_w = cw.saturating_sub(24);

    // Card 1: Theme Mode (Obsidian Mist Dark / Alabaster Mist Light) (y = 34..102).
    sb.card(&pal, x, 34, cw, 68, 10);
    sb.text_px(
        inner_x,
        42,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line("Theme Mode (Live Desktop & Apps)", inner_w),
    );
    let half_w = (inner_w.saturating_sub(10)) / 2;
    let dark_active = !state.theme.eq_ignore_ascii_case("light");
    sb.button(
        NODE_BTN_THEME_DARK,
        "ThemeDark",
        if half_w >= 200 {
            "Dark (Obsidian Mist)"
        } else {
            "Dark"
        },
        choice_style(dark_active),
        inner_x,
        66,
        half_w,
        28,
        &pal,
    );
    sb.button(
        NODE_BTN_THEME_LIGHT,
        "ThemeLight",
        if half_w >= 200 {
            "Light (Alabaster Mist)"
        } else {
            "Light"
        },
        choice_style(!dark_active),
        inner_x + half_w + 10,
        66,
        half_w,
        28,
        &pal,
    );

    // Card 2: 5 Accent Swatches (y = 110..186).
    sb.card(&pal, x, 110, cw, 76, 10);
    sb.text_px(
        inner_x,
        118,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line("Accent Color (Aurora Forge Palette)", inner_w),
    );
    let swatches: [(u64, &str, AccentKind); 5] = [
        (NODE_BTN_ACCENT_COPPER, "AccentCopper", AccentKind::Copper),
        (NODE_BTN_ACCENT_AZURE, "AccentAzure", AccentKind::Azure),
        (
            NODE_BTN_ACCENT_EMERALD,
            "AccentEmerald",
            AccentKind::Emerald,
        ),
        (
            NODE_BTN_ACCENT_AMETHYST,
            "AccentAmethyst",
            AccentKind::Amethyst,
        ),
        (
            NODE_BTN_ACCENT_GRAPHITE,
            "AccentGraphite",
            AccentKind::Graphite,
        ),
    ];
    let sw_w = (inner_w.saturating_sub(32)) / 5;
    for (idx, (nid, name, kind)) in swatches.into_iter().enumerate() {
        let sx = inner_x + (idx as u64) * (sw_w + 8);
        let sy = 142u64;
        let sh = 34u64;
        let is_cur = state.shell_theme.accent == kind;
        let (swatch_rgb, _, _, _) = kind.colors();
        sb.rounded_rect(
            sx,
            sy,
            sw_w,
            sh,
            8,
            if is_cur {
                pal.accent_soft
            } else {
                pal.bg_elevated
            },
        );
        sb.rounded_border(
            sx,
            sy,
            sw_w,
            sh,
            8,
            if is_cur { 2 } else { 1 },
            if is_cur {
                pal.accent
            } else {
                pal.border_subtle
            },
        );
        // Circular color dot swatch.
        sb.rounded_rect(sx + 8, sy + 10, 14, 14, 7, swatch_rgb);
        let lbl = fit_line(kind.label(), sw_w.saturating_sub(28));
        sb.text_px(
            sx + 26,
            center_text_y(sy, sh, 11),
            11,
            if is_cur { WEIGHT_BOLD } else { WEIGHT_MEDIUM },
            FAMILY_SANS,
            pal.text_primary,
            &lbl,
        );
        sb.push_node(
            nid,
            "button",
            name,
            kind.label(),
            "",
            is_cur,
            (sx, sy, sw_w, sh),
            &["focus", "click"],
        );
    }

    // Card 3: 4 Aurora Wallpapers (y = 194..286).
    sb.card(&pal, x, 194, cw, 92, 10);
    sb.text_px(
        inner_x,
        202,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line("Desktop Wallpaper", inner_w),
    );
    let wallpapers: [(u64, &str, &str, &str, u32, u32); 4] = [
        (
            NODE_BTN_WP_EMBER,
            "WallpaperEmber",
            "ember",
            "Ember",
            0xFF14_1322,
            0xFF47_241C,
        ),
        (
            NODE_BTN_WP_FJORD,
            "WallpaperFjord",
            "fjord",
            "Fjord",
            0xFF0E_1C2E,
            0xFF1E_3A5F,
        ),
        (
            NODE_BTN_WP_ALABASTER,
            "WallpaperAlabaster",
            "alabaster",
            "Alabaster",
            0xFFD8_E4F2,
            0xFFF3_ECE7,
        ),
        (
            NODE_BTN_WP_CARBON,
            "WallpaperCarbon",
            "carbon",
            "Carbon",
            0xFF11_1318,
            0xFF28_2F3C,
        ),
    ];
    let wp_w = (inner_w.saturating_sub(24)) / 4;
    for (idx, (nid, name, key, label, c0, c1)) in wallpapers.into_iter().enumerate() {
        let wx = inner_x + (idx as u64) * (wp_w + 8);
        let wy = 224u64;
        let wh = 52u64;
        let is_cur = state.shell_theme.wallpaper.eq_ignore_ascii_case(key);
        sb.rounded_rect(wx, wy, wp_w, wh, 8, pal.bg_elevated);
        sb.gradient(
            wx + 4,
            wy + 4,
            wp_w.saturating_sub(8),
            24,
            6,
            GRADIENT_DIAGONAL,
            c0,
            c1,
        );
        sb.rounded_border(
            wx,
            wy,
            wp_w,
            wh,
            8,
            if is_cur { 2 } else { 1 },
            if is_cur {
                pal.accent
            } else {
                pal.border_subtle
            },
        );
        sb.text_px(
            wx + 8,
            wy + 32,
            11,
            if is_cur { WEIGHT_BOLD } else { WEIGHT_MEDIUM },
            FAMILY_SANS,
            pal.text_primary,
            &fit_line(label, wp_w.saturating_sub(14)),
        );
        sb.push_node(
            nid,
            "button",
            name,
            label,
            "",
            is_cur,
            (wx, wy, wp_w, wh),
            &["focus", "click"],
        );
    }

    // Card 4: Shell Layout, Top Bar Behavior & Window Controls Placement (y = 294..470).
    sb.card(&pal, x, 294, cw, 176, 10);
    sb.text_px(
        inner_x,
        302,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line("Shell Layout (1-Click Switch)", inner_w),
    );
    let is_taskbar = state
        .shell_theme
        .layout_mode
        .eq_ignore_ascii_case("taskbar");
    sb.button(
        NODE_BTN_LAYOUT_DOCK,
        "LayoutDock",
        "Floating Dock",
        choice_style(!is_taskbar),
        inner_x,
        324,
        half_w,
        28,
        &pal,
    );
    sb.button(
        NODE_BTN_LAYOUT_TASKBAR,
        "LayoutTaskbar",
        "Full Taskbar",
        choice_style(is_taskbar),
        inner_x + half_w + 10,
        324,
        half_w,
        28,
        &pal,
    );

    sb.text_px(
        inner_x,
        360,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line("Top Bar Behavior", inner_w),
    );
    let third_w = (inner_w.saturating_sub(16)) / 3;
    let tb = state.shell_theme.top_bar_mode.as_str();
    sb.button(
        NODE_BTN_TOPBAR_ADAPTIVE,
        "TopBarAdaptive",
        "Adaptive",
        choice_style(tb.eq_ignore_ascii_case("adaptive") || tb.is_empty()),
        inner_x,
        382,
        third_w,
        26,
        &pal,
    );
    sb.button(
        NODE_BTN_TOPBAR_DOCKED,
        "TopBarDocked",
        "Docked",
        choice_style(tb.eq_ignore_ascii_case("docked")),
        inner_x + third_w + 8,
        382,
        third_w,
        26,
        &pal,
    );
    sb.button(
        NODE_BTN_TOPBAR_FLOATING,
        "TopBarFloating",
        "Floating",
        choice_style(tb.eq_ignore_ascii_case("floating")),
        inner_x + 2 * (third_w + 8),
        382,
        third_w,
        26,
        &pal,
    );

    sb.text_px(
        inner_x,
        416,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line("Window Controls Placement", inner_w),
    );
    let is_left = state.shell_theme.controls_side.eq_ignore_ascii_case("left");
    sb.button(
        NODE_BTN_CTRL_RIGHT,
        "ControlsRight",
        if half_w >= 170 {
            "Right [—][+][×]"
        } else {
            "Right"
        },
        choice_style(!is_left),
        inner_x,
        438,
        half_w,
        26,
        &pal,
    );
    sb.button(
        NODE_BTN_CTRL_LEFT,
        "ControlsLeft",
        if half_w >= 170 {
            "Left [×][—][+]"
        } else {
            "Left"
        },
        choice_style(is_left),
        inner_x + half_w + 10,
        438,
        half_w,
        26,
        &pal,
    );

    finish_settings_shell(sb, &pal, &lay, state)
}
