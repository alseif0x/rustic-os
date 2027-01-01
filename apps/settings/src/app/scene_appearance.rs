// SPDX-License-Identifier: Apache-2.0
//! RusticOS Desktop v6 Appearance Studio tab renderer.
//!
//! Features:
//! - Visual 5 Theme Pack preview cards (`Obsidian`, `Alabaster`, `Tokyo Night`,
//!   `Catppuccin Mocha`, `Nord`) rendered with each pack's authentic palette swatches
//! - Dark / Light mode `SegmentedControl` + 5 circular Accent swatches
//! - 4 Desktop Wallpaper gradient preview cards
//! - Shell Layout (`Floating Dock` / `Full Taskbar`), Top Bar mode, and Window Controls side
//!   `SegmentedControl`s inside a scrollable `Clamp(640)` viewport (`ScrollState`).

#![forbid(unsafe_code)]

use alloc::vec::Vec;
use rustic_sdk::{
    rbus::Value,
    ui_kit::{
        AccentKind, FAMILY_SANS, GRADIENT_DIAGONAL, PreferencesGroup, RADIUS_MD, RADIUS_SM,
        SceneBuilder, SegmentOption, SegmentedControl, TEXT_ALIGN_CENTER, TEXT_ALIGN_LEFT,
        ThemePack, ThemePalette, UiRect, WEIGHT_MEDIUM, WEIGHT_SEMIBOLD, center_text_y,
    },
};

use super::scene_v6::{
    begin_v6_shell, clamped_scroll, clip_viewport_nodes, finish_v6_shell, scrolled_item_y,
};
use super::wifi_flow::tab_index;
use super::*;

pub(super) const APPEARANCE_CONTENT_H: u64 = 456;

/// Renders the Desktop v6 Appearance Studio Settings tab.
pub(super) fn build_appearance_scene(
    state: &SettingsState,
    w: u64,
    h: u64,
) -> (Vec<Value>, Vec<Value>) {
    let (mut sb, pal, lay) = begin_v6_shell(state, w, h, "Appearance", false);
    let vp = lay.viewport;
    let x = lay.content.x;
    let cw = lay.content.w;
    let scroll = clamped_scroll(
        state.scroll[tab_index(SettingsTab::Appearance)],
        APPEARANCE_CONTENT_H,
        vp,
    );
    let off = scroll.offset_y;

    let vp_nodes_start = sb.nodes.len();
    sb.push_clip(vp.x, vp.y, vp.w, vp.h, 0);

    // ── Section 1: 5 Visual Theme Pack Cards (virt y = 2..88) ────────────────────────────────
    draw_theme_packs_section(&mut sb, &pal, state, x, cw, off, vp);

    // ── Section 2: Mode & Accent Color PreferencesGroup (virt y = 96..204) ───────────────────
    draw_mode_and_accent_group(&mut sb, &pal, state, x, cw, off, vp);

    // ── Section 3: Desktop Wallpapers (virt y = 212..300) ────────────────────────────────────
    draw_wallpapers_section(&mut sb, &pal, state, x, cw, off, vp);

    // ── Section 4: Shell Layout, Top Bar & Controls PreferencesGroup (virt y = 308..446) ─────
    draw_shell_chrome_group(&mut sb, &pal, state, x, cw, off, vp);

    sb.pop_clip();
    clip_viewport_nodes(&mut sb, vp, vp_nodes_start);
    scroll.draw_scrollbar(&mut sb, vp, &pal);

    finish_v6_shell(sb, &pal, &lay, state)
}

fn draw_theme_packs_section(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &SettingsState,
    x: u64,
    cw: u64,
    off: u64,
    vp: UiRect,
) {
    let sec_h = 86u64;
    let Some(sy) = scrolled_item_y(2, sec_h, off, vp) else {
        return;
    };
    sb.text_v6(
        x + 4,
        sy,
        cw.saturating_sub(8) as u16,
        13,
        WEIGHT_SEMIBOLD,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_primary,
        "Theme Pack",
    );

    let packs: [(u64, &str, ThemePack, &str); 5] = [
        (
            NODE_BTN_PACK_OBSIDIAN,
            "PackObsidian",
            ThemePack::Obsidian,
            "Obsidian",
        ),
        (
            NODE_BTN_PACK_ALABASTER,
            "PackAlabaster",
            ThemePack::Alabaster,
            "Alabaster",
        ),
        (
            NODE_BTN_PACK_TOKYO,
            "PackTokyoNight",
            ThemePack::TokyoNight,
            "Tokyo Night",
        ),
        (
            NODE_BTN_PACK_CATPPUCCIN,
            "PackCatppuccin",
            ThemePack::CatppuccinMocha,
            "Catppuccin",
        ),
        (NODE_BTN_PACK_NORD, "PackNord", ThemePack::Nord, "Nord"),
    ];

    let gap = 8u64;
    let card_w = (cw.saturating_sub(gap * 4)) / 5;
    let card_y = sy + 20;
    let card_h = 64u64;
    let active_pack = if state.theme.eq_ignore_ascii_case("light") {
        ThemePack::Alabaster
    } else {
        state.shell_theme.theme_pack
    };

    for (idx, (nid, name, pack, short_lbl)) in packs.into_iter().enumerate() {
        let cx = x + (idx as u64) * (card_w + gap);
        let is_cur = active_pack == pack;
        let preview = ThemePalette::for_pack(pack, state.shell_theme.accent);
        let pack_dot_color = match pack {
            ThemePack::Obsidian => 0xFF35_84E4,
            ThemePack::Alabaster => 0xFF2B_74D4,
            ThemePack::TokyoNight => 0xFF91_41AC,
            ThemePack::CatppuccinMocha => 0xFFCB_A6F7,
            ThemePack::Nord => 0xFF88_C0D0,
        };

        // Mini desktop window swatch preview.
        sb.rounded_rect(cx, card_y, card_w, card_h, RADIUS_MD, preview.bg_window);
        let side_w = (card_w / 3).clamp(16, 28);
        sb.fill_rect(cx + 3, card_y + 3, side_w, 34, preview.bg_sidebar);
        let body_x = cx + 3 + side_w + 3;
        let body_w = card_w.saturating_sub(side_w + 10);
        sb.rounded_rect(body_x, card_y + 6, body_w, 26, 4, preview.bg_surface);
        sb.circle(body_x + 9, card_y + 19, 4, pack_dot_color);

        // Clean label footer inside the preview card.
        sb.text_v6(
            cx + 4,
            card_y + 44,
            card_w.saturating_sub(8) as u16,
            10,
            if is_cur {
                WEIGHT_SEMIBOLD
            } else {
                WEIGHT_MEDIUM
            },
            FAMILY_SANS,
            TEXT_ALIGN_CENTER,
            true,
            preview.text_primary,
            short_lbl,
        );
        sb.rounded_border(
            cx,
            card_y,
            card_w,
            card_h,
            RADIUS_MD,
            if is_cur { 2 } else { 1 },
            if is_cur {
                pal.accent
            } else {
                pal.border_subtle
            },
        );
        sb.push_node(
            nid,
            "button",
            name,
            pack.label(),
            if is_cur { "selected" } else { "" },
            false,
            (cx, card_y, card_w, card_h),
            &["click"],
        );
    }
}

fn draw_mode_and_accent_group(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &SettingsState,
    x: u64,
    cw: u64,
    off: u64,
    vp: UiRect,
) {
    let grp = PreferencesGroup {
        title: Some("Color Mode & Accent"),
        description: None,
        row_count: 2,
        row_h: 42,
    };
    let Some(sy) = scrolled_item_y(96, grp.total_height(), off, vp) else {
        return;
    };
    let rows = grp.render(sb, UiRect::new(x, sy, cw, grp.total_height()), pal);

    // Row 0: Dark / Light Mode SegmentedControl.
    let r0 = rows[0];
    let seg_w = 200u64.min(r0.w / 2);
    let seg_rect = UiRect::new(r0.right().saturating_sub(14 + seg_w), r0.y + 7, seg_w, 28);
    sb.text_v6(
        r0.x + 14,
        center_text_y(r0.y, r0.h, 12),
        seg_rect.x.saturating_sub(r0.x + 22) as u16,
        12,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_primary,
        "Color Mode",
    );
    let dark_active = !state.theme.eq_ignore_ascii_case("light");
    let mode_opts = [
        SegmentOption {
            id: NODE_BTN_THEME_DARK,
            name: "ThemeDark",
            label: "Dark",
            icon_id: None,
        },
        SegmentOption {
            id: NODE_BTN_THEME_LIGHT,
            name: "ThemeLight",
            label: "Light",
            icon_id: None,
        },
    ];
    SegmentedControl {
        options: &mode_opts,
        active_idx: usize::from(!dark_active),
    }
    .render(sb, seg_rect, pal);

    // Row 1: 5 Accent Color Swatches.
    let r1 = rows[1];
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
    let inner_x = r1.x + 14;
    let inner_w = r1.w.saturating_sub(28);
    let gap = 6u64;
    let sw_w = (inner_w.saturating_sub(gap * 4)) / 5;
    let sw_y = r1.y + 7;
    let sw_h = 28u64;
    for (idx, (nid, name, kind)) in swatches.into_iter().enumerate() {
        let sx = inner_x + (idx as u64) * (sw_w + gap);
        let is_cur = state.shell_theme.accent == kind;
        let (rgb, _, _) = kind.colors_for_mode(pal.dark);
        sb.rounded_rect(
            sx,
            sw_y,
            sw_w,
            sw_h,
            RADIUS_SM,
            if is_cur {
                pal.accent_soft
            } else {
                pal.bg_elevated
            },
        );
        if is_cur {
            sb.rounded_border(sx, sw_y, sw_w, sw_h, RADIUS_SM, 2, pal.accent);
        }
        sb.circle(sx + 13, sw_y + sw_h / 2, 6, rgb);
        if sw_w >= 64 {
            sb.text_v6(
                sx + 24,
                center_text_y(sw_y, sw_h, 10),
                sw_w.saturating_sub(28) as u16,
                10,
                if is_cur {
                    WEIGHT_SEMIBOLD
                } else {
                    WEIGHT_MEDIUM
                },
                FAMILY_SANS,
                TEXT_ALIGN_LEFT,
                true,
                pal.text_primary,
                kind.label(),
            );
        }
        sb.push_node(
            nid,
            "button",
            name,
            kind.label(),
            if is_cur { "selected" } else { "" },
            false,
            (sx, sw_y, sw_w, sw_h),
            &["click"],
        );
    }
}

fn draw_wallpapers_section(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &SettingsState,
    x: u64,
    cw: u64,
    off: u64,
    vp: UiRect,
) {
    let sec_h = 84u64;
    let Some(sy) = scrolled_item_y(212, sec_h, off, vp) else {
        return;
    };
    sb.text_v6(
        x + 4,
        sy,
        cw.saturating_sub(8) as u16,
        13,
        WEIGHT_SEMIBOLD,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_primary,
        "Desktop Wallpaper",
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
    let gap = 8u64;
    let wp_w = (cw.saturating_sub(gap * 3)) / 4;
    let wy = sy + 20;
    let wh = 60u64;
    for (idx, (nid, name, key, label, c0, c1)) in wallpapers.into_iter().enumerate() {
        let wx = x + (idx as u64) * (wp_w + gap);
        let is_cur = state.shell_theme.wallpaper.eq_ignore_ascii_case(key);
        sb.rounded_rect(wx, wy, wp_w, wh, RADIUS_MD, pal.bg_surface);
        sb.gradient(
            wx + 4,
            wy + 4,
            wp_w.saturating_sub(8),
            32,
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
            RADIUS_MD,
            if is_cur { 2 } else { 1 },
            if is_cur {
                pal.accent
            } else {
                pal.border_subtle
            },
        );
        sb.text_v6(
            wx + 6,
            wy + 41,
            wp_w.saturating_sub(12) as u16,
            10,
            if is_cur {
                WEIGHT_SEMIBOLD
            } else {
                WEIGHT_MEDIUM
            },
            FAMILY_SANS,
            TEXT_ALIGN_CENTER,
            true,
            pal.text_primary,
            label,
        );
        sb.push_node(
            nid,
            "button",
            name,
            label,
            if is_cur { "selected" } else { "" },
            false,
            (wx, wy, wp_w, wh),
            &["click"],
        );
    }
}

fn draw_shell_chrome_group(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &SettingsState,
    x: u64,
    cw: u64,
    off: u64,
    vp: UiRect,
) {
    let grp = PreferencesGroup {
        title: Some("Shell Layout & Window Chrome"),
        description: None,
        row_count: 3,
        row_h: 38,
    };
    let Some(sy) = scrolled_item_y(308, grp.total_height(), off, vp) else {
        return;
    };
    let rows = grp.render(sb, UiRect::new(x, sy, cw, grp.total_height()), pal);

    // Row 0: Shell Layout (Floating Dock / Full Taskbar).
    let r0 = rows[0];
    let seg_w = (r0.w * 54 / 100).clamp(180, 260);
    let seg0 = UiRect::new(r0.right().saturating_sub(14 + seg_w), r0.y + 5, seg_w, 28);
    sb.text_v6(
        r0.x + 14,
        center_text_y(r0.y, r0.h, 12),
        seg0.x.saturating_sub(r0.x + 20) as u16,
        12,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_primary,
        "Shell Layout",
    );
    let is_taskbar = state
        .shell_theme
        .layout_mode
        .eq_ignore_ascii_case("taskbar");
    let lay_opts = [
        SegmentOption {
            id: NODE_BTN_LAYOUT_DOCK,
            name: "LayoutDock",
            label: "Floating Dock",
            icon_id: None,
        },
        SegmentOption {
            id: NODE_BTN_LAYOUT_TASKBAR,
            name: "LayoutTaskbar",
            label: "Full Taskbar",
            icon_id: None,
        },
    ];
    SegmentedControl {
        options: &lay_opts,
        active_idx: usize::from(is_taskbar),
    }
    .render(sb, seg0, pal);

    // Row 1: Top Bar Behavior (Adaptive / Docked / Floating).
    let r1 = rows[1];
    let seg1 = UiRect::new(r1.right().saturating_sub(14 + seg_w), r1.y + 5, seg_w, 28);
    sb.text_v6(
        r1.x + 14,
        center_text_y(r1.y, r1.h, 12),
        seg1.x.saturating_sub(r1.x + 20) as u16,
        12,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_primary,
        "Top Bar",
    );
    let tb = state.shell_theme.top_bar_mode.as_str();
    let tb_idx = if tb.eq_ignore_ascii_case("docked") {
        1
    } else if tb.eq_ignore_ascii_case("floating") {
        2
    } else {
        0
    };
    let tb_opts = [
        SegmentOption {
            id: NODE_BTN_TOPBAR_ADAPTIVE,
            name: "TopBarAdaptive",
            label: "Adaptive",
            icon_id: None,
        },
        SegmentOption {
            id: NODE_BTN_TOPBAR_DOCKED,
            name: "TopBarDocked",
            label: "Docked",
            icon_id: None,
        },
        SegmentOption {
            id: NODE_BTN_TOPBAR_FLOATING,
            name: "TopBarFloating",
            label: "Floating",
            icon_id: None,
        },
    ];
    SegmentedControl {
        options: &tb_opts,
        active_idx: tb_idx,
    }
    .render(sb, seg1, pal);

    // Row 2: Window Controls Side (Right / Left).
    let r2 = rows[2];
    let seg2 = UiRect::new(r2.right().saturating_sub(14 + seg_w), r2.y + 5, seg_w, 28);
    sb.text_v6(
        r2.x + 14,
        center_text_y(r2.y, r2.h, 12),
        seg2.x.saturating_sub(r2.x + 20) as u16,
        12,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_primary,
        "Window Controls",
    );
    let is_left = state.shell_theme.controls_side.eq_ignore_ascii_case("left");
    let ctrl_opts = [
        SegmentOption {
            id: NODE_BTN_CTRL_RIGHT,
            name: "ControlsRight",
            label: "Right",
            icon_id: None,
        },
        SegmentOption {
            id: NODE_BTN_CTRL_LEFT,
            name: "ControlsLeft",
            label: "Left",
            icon_id: None,
        },
    ];
    SegmentedControl {
        options: &ctrl_opts,
        active_idx: usize::from(is_left),
    }
    .render(sb, seg2, pal);
}
