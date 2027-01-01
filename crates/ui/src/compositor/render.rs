// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 wallpaper caching, window + semantic-tree compositing, and shared
//! frosted card / typography / calendar math helpers (`M91`).

use crate::blur::CachedBlurWallpaper;
use crate::color::{Color, blend_argb};
use crate::draw::{
    blend_argb_cov, fill_rounded_rect_clipped, fill_rounded_rect_corners, stroke_rounded_rect,
    walk_rounded_rect,
};
use crate::font::GLYPH_HEIGHT;
use crate::glyph_atlas::{FontFamily, FontWeight, TypographyEngine};
use crate::semantic::{NodeId, Role, SemanticNode};
use crate::shadow::{ShadowCache, ShadowElevation};
use crate::surface::{Rect, Surface};

use super::chrome::{WindowCornerMode, render_v5_window_with_mode_opt};
use super::shell_bar::{is_window_maximized, top_bar_is_hidden};
use super::shell_theme::{ShellLayoutMode, ShellPalette, WindowControlsSide, dp};
use super::*;

const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const MONTHS_SHORT: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

#[allow(clippy::too_many_arguments)]
pub(super) fn draw_text_w(
    surf: &mut Surface,
    typo: &mut TypographyEngine,
    w: FontWeight,
    px: u32,
    x: i32,
    y: i32,
    fg: Color,
    text: &str,
    clip: Option<Rect>,
) {
    let _ = typo.draw_text_weighted(surf, FontFamily::Sans, w, px, x, y, text, fg, clip);
}

pub(super) fn draw_vcentered(
    desktop: &mut Desktop,
    rect: Rect,
    x: i32,
    w: FontWeight,
    px: u32,
    fg: Color,
    text: &str,
) {
    let clip = desktop.surface.bounds();
    draw_vcentered_clipped(desktop, rect, x, w, px, fg, text, clip);
}

#[allow(clippy::too_many_arguments)]
pub(super) fn draw_vcentered_clipped(
    desktop: &mut Desktop,
    rect: Rect,
    x: i32,
    w: FontWeight,
    px: u32,
    fg: Color,
    text: &str,
    clip: Rect,
) {
    let Some(vis) = rect.intersect(clip) else {
        return;
    };
    let ty = rect.y
        + desktop
            .typography
            .vertical_center_y(FontFamily::Sans, px, 0, rect.h) as i32;
    draw_text_w(
        &mut desktop.surface,
        &mut desktop.typography,
        w,
        px,
        x,
        ty,
        fg,
        text,
        Some(vis),
    );
}

pub(super) fn draw_frosted_card(
    desktop: &mut Desktop,
    rect: Rect,
    radius: u32,
    elev: ShadowElevation,
) {
    let clip = desktop.surface.bounds();
    draw_frosted_card_clipped(desktop, rect, radius, elev, clip);
}

pub(super) fn draw_frosted_card_clipped(
    desktop: &mut Desktop,
    rect: Rect,
    radius: u32,
    elev: ShadowElevation,
    clip: Rect,
) {
    let Some(clip) = clip.intersect(desktop.surface.bounds()) else {
        return;
    };
    let pal = desktop.shell_palette();
    let r = radius.min(64);
    if !desktop.a11y.high_contrast {
        if elev
            .expand_bounds_scaled(rect, desktop.display_scale)
            .intersect(clip)
            .is_some()
        {
            desktop
                .shadow_cache
                .select_or_bake_scaled(r, elev, desktop.display_scale);
            desktop.shadow_cache.draw(&mut desktop.surface, rect, clip);
        }
        if rect.intersect(clip).is_none() {
            return;
        }
        if let Some(ref blur) = desktop.wallpaper_blur {
            blur.blit_glass_region(
                &mut desktop.surface,
                rect,
                [r; 4],
                pal.glass_tint,
                pal.specular_top,
                clip,
            );
        } else {
            fill_rounded_rect_clipped(&mut desktop.surface, rect, r, pal.window_bg, clip);
        }
    } else {
        if rect.intersect(clip).is_none() {
            return;
        }
        fill_rounded_rect_clipped(&mut desktop.surface, rect, r, pal.window_bg, clip);
    }
    let bw = if desktop.a11y.high_contrast {
        dp(2, desktop.chrome_scale_pct())
    } else {
        dp(1, desktop.chrome_scale_pct())
    };
    stroke_rounded_rect(&mut desktop.surface, rect, r, bw, pal.border_active, clip);
}

/// Area-averaged (box/bilinear up to 4x4 stratified taps) thumbnail pixel sampler.
/// Eliminates nearest-neighbor text aliasing in Mission Control, Snap Assist, and Alt+Tab.
#[inline]
fn sample_thumbnail_area(
    src_px: &[u32],
    sw: usize,
    sh: usize,
    lx: u32,
    ly: u32,
    dst_w: u32,
    dst_h: u32,
) -> u32 {
    let sx0 = (((u64::from(lx) * sw as u64) / u64::from(dst_w)) as usize).min(sw - 1);
    let sx1 = ((((u64::from(lx) + 1) * sw as u64) / u64::from(dst_w)) as usize).clamp(sx0 + 1, sw);
    let sy0 = (((u64::from(ly) * sh as u64) / u64::from(dst_h)) as usize).min(sh - 1);
    let sy1 = ((((u64::from(ly) + 1) * sh as u64) / u64::from(dst_h)) as usize).clamp(sy0 + 1, sh);
    let span_x = sx1 - sx0;
    let span_y = sy1 - sy0;
    if span_x <= 1 && span_y <= 1 {
        return src_px[sy0 * sw + sx0];
    }
    let step_x = (span_x / 4).max(1);
    let step_y = (span_y / 4).max(1);
    let (mut sum_a, mut sum_r, mut sum_g, mut sum_b, mut cnt) = (0u32, 0u32, 0u32, 0u32, 0u32);
    let mut sy = sy0;
    while sy < sy1 {
        let row = sy * sw;
        let mut sx = sx0;
        while sx < sx1 {
            let p = src_px[row + sx];
            sum_a += (p >> 24) & 0xFF;
            sum_r += (p >> 16) & 0xFF;
            sum_g += (p >> 8) & 0xFF;
            sum_b += p & 0xFF;
            cnt += 1;
            sx += step_x;
        }
        sy += step_y;
    }
    let half = cnt / 2;
    let a = (sum_a + half) / cnt;
    let r = (sum_r + half) / cnt;
    let g = (sum_g + half) / cnt;
    let b = (sum_b + half) / cnt;
    (a << 24) | (r << 16) | (g << 8) | b
}

/// Renders a downsampled rounded-corner live preview thumbnail of `desktop.windows[win_idx]`
/// into `dst` (for Mission Control Overview, Snap Assist, and Alt+Tab).
pub(super) fn draw_window_thumbnail(
    desktop: &mut Desktop,
    win_idx: usize,
    dst: Rect,
    radius: u32,
    pal: &ShellPalette,
) {
    if dst.is_empty() || win_idx >= desktop.windows.len() {
        return;
    }
    let clip = desktop.surface.bounds();
    let r = radius.min(dst.w / 2).min(dst.h / 2);
    let bw = dp(1, desktop.chrome_scale_pct());
    fill_rounded_rect_clipped(&mut desktop.surface, dst, r, pal.window_bg, clip);

    if let Some(ref cs) = desktop.windows[win_idx].client_surface {
        let (sw, sh) = (cs.width(), cs.height());
        if sw > 0 && sh > 0 {
            let src_px = cs.pixels();
            let sw_u = sw as usize;
            let sh_u = sh as usize;
            let dst_w = dst.w.max(1);
            let dst_h = dst.h.max(1);
            walk_rounded_rect(
                &mut desktop.surface,
                dst,
                [r; 4],
                clip,
                |span, lx0, ly, _, _| {
                    for (i, d) in span.iter_mut().enumerate() {
                        let s = sample_thumbnail_area(
                            src_px,
                            sw_u,
                            sh_u,
                            lx0 + i as u32,
                            ly,
                            dst_w,
                            dst_h,
                        );
                        *d = blend_argb(s, *d);
                    }
                },
                |dst_px, lx, ly, _, _, cov| {
                    let s = sample_thumbnail_area(src_px, sw_u, sh_u, lx, ly, dst_w, dst_h);
                    blend_argb_cov(dst_px, s, cov);
                },
            );
        }
    } else {
        // Miniature live schematic when the window has no offscreen pixel surface yet.
        let hdr_h = (dst.h / 6).clamp(6, 16);
        let hdr = Rect::new(dst.x, dst.y, dst.w, hdr_h);
        fill_rounded_rect_corners(
            &mut desktop.surface,
            hdr,
            [r, r, 0, 0],
            pal.title_active,
            clip,
        );
        let bar_y = hdr.bottom() + 4;
        if bar_y + 8 < dst.bottom() && dst.w > 16 {
            fill_rounded_rect_clipped(
                &mut desktop.surface,
                Rect::new(dst.x + 8, bar_y, (dst.w - 16) * 2 / 3, 6),
                2,
                pal.capsule_hover,
                clip,
            );
        }
        if bar_y + 18 < dst.bottom() && dst.w > 16 {
            fill_rounded_rect_clipped(
                &mut desktop.surface,
                Rect::new(dst.x + 8, bar_y + 10, (dst.w - 16) / 2, 5),
                2,
                pal.capsule_bg,
                clip,
            );
        }
    }
    stroke_rounded_rect(&mut desktop.surface, dst, r, bw, pal.border_inactive, clip);
}

impl Desktop {
    /// Renders Aurora Forge v5 M92 overlays in proper z-order above the desktop scene.
    pub(super) fn render_m92_overlays(&mut self) {
        self.render_mini_perf_hud();
        match self.m92.active_overlay {
            ShellOverlayKind::ControlCenter => self.render_control_center(),
            ShellOverlayKind::ClipboardHistory => self.render_clipboard_history(),
            ShellOverlayKind::SnapLayoutsPicker => self.render_snap_layouts_picker(),
            _ => {}
        }
        self.render_quick_drawer();
    }
}

impl Desktop {
    pub(super) fn ensure_wallpaper_cache(&mut self) {
        let (w, h) = (self.surface.width(), self.surface.height());
        let mismatch = self
            .wallpaper_cache
            .as_ref()
            .is_none_or(|wp| wp.width() != w || wp.height() != h);
        if !self.wallpaper_dirty && !mismatch && self.wallpaper_blur.is_some() {
            return;
        }
        let mut wp = Surface::new(w, h, self.shell_palette().canvas_bg);
        crate::gradient::render_wallpaper(&mut wp, self.shell_config.wallpaper);
        let blur = CachedBlurWallpaper::build_from_wallpaper(&wp, 16);
        self.wallpaper_cache = Some(wp);
        self.wallpaper_blur = Some(blur);
        self.wallpaper_dirty = false;
    }

    pub(super) fn window_corner_mode(&self, win: &Window) -> WindowCornerMode {
        if (win.flags & WIN_FLAG_FULLSCREEN) != 0 || is_window_maximized(self, win) {
            return WindowCornerMode::Maximized;
        }
        let s = self.chrome_scale_pct();
        let top_thresh = (dp(TOP_BAR_HEIGHT_DP, s) + dp(TOP_BAR_DOCK_SNAP_MARGIN_DP, s)) as i32;
        if self.shell_config.layout_mode == ShellLayoutMode::FloatingDock
            && !top_bar_is_hidden(self)
            && (win.flags & WIN_FLAG_OVERLAY) == 0
            && win.bounds.y <= top_thresh
        {
            WindowCornerMode::TopSnapped
        } else {
            WindowCornerMode::Floating
        }
    }
}

pub(super) fn split_status_clock(status: &str) -> (&str, Option<&str>) {
    let trimmed = status.trim();
    if trimmed.len() == 5
        && trimmed.as_bytes()[2] == b':'
        && trimmed.as_bytes()[0].is_ascii_digit()
        && trimmed.as_bytes()[1].is_ascii_digit()
        && trimmed.as_bytes()[3].is_ascii_digit()
        && trimmed.as_bytes()[4].is_ascii_digit()
    {
        return ("", Some(trimmed));
    }
    if let Some((prefix, tail)) = status.rsplit_once(" | ")
        && tail.len() == 5
        && tail.as_bytes()[2] == b':'
    {
        return (prefix, Some(tail));
    }
    (status, None)
}

pub(super) const fn days_in_month(year: u16, month: u8) -> u8 {
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

pub(super) const fn month_name(month: u8) -> &'static str {
    if month >= 1 && month <= 12 {
        MONTHS[(month - 1) as usize]
    } else {
        "Month"
    }
}

pub(super) const fn month_short_name(month: u8) -> &'static str {
    if month >= 1 && month <= 12 {
        MONTHS_SHORT[(month - 1) as usize]
    } else {
        "Mon"
    }
}

pub(super) const fn weekday_mon0(year: u16, month: u8, day: u8) -> u8 {
    const T: [u16; 12] = [0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4];
    let m = if month < 1 || month > 12 {
        1
    } else {
        month as usize
    };
    let y = if m < 3 { year.saturating_sub(1) } else { year };
    let sun0 = (y + y / 4 - y / 100 + y / 400 + T[m - 1] + day as u16) % 7;
    ((sun0 + 6) % 7) as u8
}

/// Per-window compositor-owned interactive highlight, focus ring, and text caret visual state.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct WindowInteractionState {
    pub hovered_btn: Option<ChromeButton>,
    pub hovered_node: Option<NodeId>,
    pub pressed_node: Option<NodeId>,
    pub pointer_pos: (i32, i32),
    pub focus_visible: bool,
    pub caret_node: Option<NodeId>,
    pub caret_pos: usize,
    pub caret_visible: bool,
    pub select_all: bool,
}

/// Renders an Aurora Forge v5 window frame plus semantic-tree widgets, interactive hover/pressed
/// highlights, unified focus ring, and active `Role::TextInput` caret.
#[allow(clippy::too_many_arguments)]
pub(super) fn render_v5_window_complete(
    target: &mut Surface,
    typography: &mut TypographyEngine,
    icons: &mut crate::icons::IconAtlas,
    shadow_cache: &mut ShadowCache,
    palette: &ShellPalette,
    win: &Window,
    corner_mode: WindowCornerMode,
    controls_side: WindowControlsSide,
    interaction: WindowInteractionState,
    a11y: A11yConfig,
    scale_pct: u16,
    client_opaque: bool,
    scale_client: bool,
    clip: Rect,
) {
    let scale = u32::from(scale_pct);
    let Some(clip) = clip.intersect(target.bounds()) else {
        return;
    };
    render_v5_window_with_mode_opt(
        target,
        typography,
        icons,
        shadow_cache,
        palette,
        win,
        win.active,
        corner_mode,
        controls_side,
        interaction.hovered_btn,
        scale,
        client_opaque,
        scale_client,
        clip,
    );
    let client_rect = if (win.flags & (WIN_FLAG_FRAMELESS | WIN_FLAG_FULLSCREEN | WIN_FLAG_OVERLAY))
        != 0
    {
        win.bounds
    } else if super::chrome_csd::is_unified_header(win.flags) {
        super::chrome_csd::csd_client_rect(win.bounds, corner_mode == WindowCornerMode::Maximized)
    } else if corner_mode == WindowCornerMode::Maximized {
        let bar = WindowChrome::v5_title_bar_rect(win.bounds, scale);
        Rect::new(
            win.bounds.x,
            win.bounds.y.saturating_add_unsigned(bar.h),
            win.bounds.w,
            win.bounds.h.saturating_sub(bar.h),
        )
    } else {
        WindowChrome::v5_client_rect(win.bounds, scale)
    };
    if let Some(vis_client) = client_rect.intersect(clip) {
        if win.client_surface.is_some() {
            if win.active && !scale_client {
                render_client_interactive_state(
                    target,
                    win,
                    client_rect,
                    vis_client,
                    palette,
                    interaction,
                    a11y,
                    scale_pct,
                );
                if let Some(fid) = win.tree.focused_node()
                    && let Some(node) = win.tree.get(fid)
                    && !node.bounds.is_empty()
                {
                    let abs = Rect::new(
                        client_rect.x + node.bounds.x,
                        client_rect.y + node.bounds.y,
                        node.bounds.w,
                        node.bounds.h,
                    );
                    if abs.intersect(vis_client).is_some() {
                        let self_caret = node.actions.iter().any(|a| a == "self_caret");
                        let show_ring = a11y.focus_ring
                            && !self_caret
                            && (interaction.focus_visible
                                || a11y.high_contrast
                                || node.role == Role::TextInput);
                        if show_ring {
                            draw_focus_ring(
                                target,
                                abs,
                                vis_client,
                                palette.accent,
                                a11y,
                                scale_pct,
                            );
                        }
                        if node.role == Role::TextInput && !self_caret {
                            let pos = if interaction.caret_node == Some(fid) {
                                interaction.caret_pos
                            } else {
                                node.value.chars().count()
                            };
                            let sel_all =
                                interaction.select_all && interaction.caret_node == Some(fid);
                            draw_text_input_caret(
                                target,
                                typography,
                                node,
                                abs,
                                vis_client,
                                palette,
                                a11y,
                                scale_pct,
                                true,
                                pos,
                                interaction.caret_visible,
                                sel_all,
                            );
                        }
                    }
                }
            }
        } else {
            for id in win.tree.ordered_ids() {
                if let Some(node) = win.tree.get(id) {
                    render_semantic_node(
                        target,
                        typography,
                        node,
                        client_rect,
                        vis_client,
                        palette,
                        win.active,
                        interaction,
                        a11y,
                        scale_pct,
                    );
                }
            }
        }
    }
    if super::chrome_csd::is_unified_header(win.flags) {
        let radii = super::chrome::v5_window_radii(win.flags, corner_mode, scale);
        let csd_ctx = super::chrome::FrameCtx {
            palette,
            win,
            is_active: win.active,
            corner_mode,
            side: controls_side,
            hovered_btn: interaction.hovered_btn,
            scale_pct: scale,
            client_opaque,
            scale_client,
            clip,
        };
        super::chrome_csd::overlay_csd_capsules_and_rim(target, icons, &csd_ctx, radii);
    }
    if a11y.high_contrast
        && win.active
        && (win.flags & WIN_FLAG_FULLSCREEN) == 0
        && win.bounds.intersect(clip).is_some()
    {
        target.draw_rect_outline(win.bounds, 3, HC_BORDER_ACTIVE);
    }
}

#[allow(clippy::too_many_arguments)]
fn render_client_interactive_state(
    target: &mut Surface,
    win: &Window,
    client_rect: Rect,
    vis_client: Rect,
    palette: &ShellPalette,
    interaction: WindowInteractionState,
    a11y: A11yConfig,
    scale_pct: u16,
) {
    if a11y.high_contrast {
        return;
    }
    let (px, py) = interaction.pointer_pos;
    if let Some(pnid) = interaction.pressed_node
        && let Some(node) = win.tree.get(pnid)
        && !node.is_disabled()
        && !node.bounds.is_empty()
    {
        let abs = Rect::new(
            client_rect.x + node.bounds.x,
            client_rect.y + node.bounds.y,
            node.bounds.w,
            node.bounds.h,
        );
        if abs.contains_point(px, py) && abs.intersect(vis_client).is_some() {
            draw_node_interactive_overlay(target, abs, vis_client, palette, true, scale_pct);
            return;
        }
    }
    if interaction.pressed_node.is_none()
        && let Some(hnid) = interaction.hovered_node
        && let Some(node) = win.tree.get(hnid)
        && !node.is_disabled()
        && !node.bounds.is_empty()
    {
        let abs = Rect::new(
            client_rect.x + node.bounds.x,
            client_rect.y + node.bounds.y,
            node.bounds.w,
            node.bounds.h,
        );
        if abs.intersect(vis_client).is_some() {
            draw_node_interactive_overlay(target, abs, vis_client, palette, false, scale_pct);
        }
    }
}

fn draw_node_interactive_overlay(
    target: &mut Surface,
    abs: Rect,
    vis_client: Rect,
    palette: &ShellPalette,
    pressed: bool,
    scale_pct: u16,
) {
    let radius = if abs.w.abs_diff(abs.h) <= 2 {
        abs.w.min(abs.h) / 2
    } else {
        dp(6, u32::from(scale_pct)).min(abs.w / 2).min(abs.h / 2)
    };
    let fill = if palette.is_light() {
        if pressed {
            Color::rgba(0x00, 0x00, 0x00, 18)
        } else {
            Color::rgba(0x00, 0x00, 0x00, 10)
        }
    } else if pressed {
        Color::rgba(0xFF, 0xFF, 0xFF, 24)
    } else {
        Color::rgba(0xFF, 0xFF, 0xFF, 14)
    };
    fill_rounded_rect_clipped(target, abs, radius, fill, vis_client);
}

#[allow(clippy::too_many_arguments)]
fn draw_text_input_caret(
    target: &mut Surface,
    typography: &TypographyEngine,
    node: &SemanticNode,
    abs: Rect,
    vis_client: Rect,
    palette: &ShellPalette,
    a11y: A11yConfig,
    scale_pct: u16,
    has_client_surface: bool,
    caret_pos: usize,
    caret_visible: bool,
    select_all: bool,
) {
    if abs.w < 6 || abs.h < 6 {
        return;
    }
    let char_len = node.value.chars().count();
    let clamped = caret_pos.min(char_len);
    let is_private = crate::a11y_boot::is_private_semantic_node(node);
    let font_px = ui_font_px_for_scale(scale_pct);
    let pad_x = if has_client_surface {
        dp(12, u32::from(scale_pct)) as i32
    } else {
        4
    };
    let mask_ch = if node.text.starts_with('\u{2022}') {
        '\u{2022}'
    } else {
        '*'
    };

    let prefix_w = if clamped == 0 {
        0
    } else if is_private {
        let mut masked = alloc::string::String::with_capacity(clamped * mask_ch.len_utf8());
        for _ in 0..clamped {
            masked.push(mask_ch);
        }
        typography
            .measure_text(FontFamily::Sans, font_px, &masked)
            .0
    } else {
        let byte_end = node
            .value
            .char_indices()
            .nth(clamped)
            .map_or(node.value.len(), |(i, _)| i);
        typography
            .measure_text(FontFamily::Sans, font_px, &node.value[..byte_end])
            .0
    };

    let scale = u32::from(scale_pct);
    let inset_y = (abs.h / 5).clamp(dp(3, scale), dp(6, scale)) as i32;
    let caret_y = abs.y.saturating_add(inset_y);
    let caret_h = abs
        .h
        .saturating_sub((inset_y as u32).saturating_mul(2))
        .max(4);

    if select_all && char_len > 0 {
        let full_w = if is_private {
            let mut masked = alloc::string::String::with_capacity(char_len * mask_ch.len_utf8());
            for _ in 0..char_len {
                masked.push(mask_ch);
            }
            typography
                .measure_text(FontFamily::Sans, font_px, &masked)
                .0
        } else {
            typography
                .measure_text(FontFamily::Sans, font_px, &node.value)
                .0
        };
        let max_sel_w = abs.w.saturating_sub((pad_x as u32).saturating_add(4));
        let sel_w = full_w.min(max_sel_w);
        if sel_w > 0
            && let Some(sv) = Rect::new(abs.x.saturating_add(pad_x), caret_y, sel_w, caret_h)
                .intersect(vis_client)
        {
            target.fill_rect(sv, palette.accent.with_alpha(64));
        }
    }

    if !caret_visible {
        return;
    }
    let caret_w = if scale_pct >= 150 { 3 } else { 2 };
    let max_x = abs
        .right()
        .saturating_sub(caret_w as i32 + 2)
        .max(abs.x + 2);
    let caret_x = abs
        .x
        .saturating_add(pad_x)
        .saturating_add(prefix_w as i32)
        .clamp(abs.x + 2, max_x);
    let caret_rect = Rect::new(caret_x, caret_y, caret_w, caret_h);
    let caret_color = if a11y.high_contrast {
        super::a11y::HC_FOCUS_OUTER
    } else {
        palette.accent
    };
    if let Some(cv) = caret_rect.intersect(vis_client) {
        target.fill_rect(cv, caret_color);
    }
}

#[allow(clippy::too_many_arguments)]
fn render_semantic_node(
    target: &mut Surface,
    typo: &mut TypographyEngine,
    node: &SemanticNode,
    client_rect: Rect,
    vis_clip: Rect,
    pal: &ShellPalette,
    win_active: bool,
    interaction: WindowInteractionState,
    a11y: A11yConfig,
    scale_pct: u16,
) {
    if node.bounds.is_empty() {
        return;
    }
    let fpx = ui_font_px_for_scale(scale_pct);
    let abs = Rect::new(
        client_rect.x + node.bounds.x,
        client_rect.y + node.bounds.y,
        node.bounds.w,
        node.bounds.h,
    );
    let Some(vis) = abs.intersect(vis_clip) else {
        return;
    };
    let fg_def = if a11y.high_contrast {
        Color::WHITE
    } else if pal.is_light() && node.fg_color == Color::TEXT_PRIMARY {
        pal.text_primary
    } else {
        node.fg_color
    };
    let label = if !node.text.is_empty() {
        node.text.as_str()
    } else {
        node.name.as_str()
    };
    let vcenter = |t: &str, ty: &TypographyEngine| {
        let (_, lh) = ty.measure_text(FontFamily::Sans, fpx, t);
        abs.y.saturating_add_unsigned(abs.h.saturating_sub(lh) / 2)
    };
    match node.role {
        Role::Button => {
            target.fill_rect(vis, node.bg_color.unwrap_or(pal.capsule_hover));
            target.draw_rect_outline(vis, 1, pal.border_active);
            let ty = vcenter(label, typo);
            let _ = typo.draw_text(
                target,
                FontFamily::Sans,
                fpx,
                abs.x + 6,
                ty,
                fg_def,
                label,
                Some(vis),
            );
        }
        Role::TextInput => {
            target.fill_rect(vis, node.bg_color.unwrap_or(pal.title_inactive));
            target.draw_rect_outline(vis, 1, pal.border_inactive);
            let (txt, fg) = if !node.value.is_empty() {
                (node.value.as_str(), fg_def)
            } else if !node.text.is_empty() {
                (node.text.as_str(), fg_def)
            } else {
                (node.name.as_str(), pal.text_muted)
            };
            let ty = vcenter(txt, typo);
            let _ = typo.draw_text(
                target,
                FontFamily::Sans,
                fpx,
                abs.x + 4,
                ty,
                fg,
                txt,
                Some(vis),
            );
        }
        Role::StatusBar => {
            target.fill_rect(vis, node.bg_color.unwrap_or(pal.title_inactive));
            let ty = vcenter(label, typo);
            let _ = typo.draw_text(
                target,
                FontFamily::Sans,
                fpx,
                abs.x + 4,
                ty,
                fg_def,
                label,
                Some(vis),
            );
        }
        Role::Link => {
            if let Some(bg) = node.bg_color {
                target.fill_rect(vis, bg);
            }
            let stats = typo.draw_text(
                target,
                FontFamily::Sans,
                fpx,
                abs.x + 2,
                abs.y + 2,
                pal.accent,
                label,
                Some(vis),
            );
            if stats.width > 0 {
                let ul = Rect::new(
                    abs.x + 2,
                    abs.y + 2 + stats.height.max(GLYPH_HEIGHT).saturating_sub(2) as i32,
                    stats.width,
                    1,
                );
                if let Some(uv) = ul.intersect(vis) {
                    target.fill_rect(uv, pal.accent);
                }
            }
        }
        Role::Heading | Role::Paragraph | Role::ListItem | Role::Label => {
            if let Some(bg) = node.bg_color {
                target.fill_rect(vis, bg);
            }
            let _ = typo.draw_text(
                target,
                FontFamily::Sans,
                fpx,
                abs.x + 2,
                abs.y + 2,
                fg_def,
                label,
                Some(vis),
            );
        }
        _ => {
            if let Some(bg) = node.bg_color {
                target.fill_rect(vis, bg);
            }
            if !node.text.is_empty() {
                let _ = typo.draw_text(
                    target,
                    FontFamily::Sans,
                    fpx,
                    abs.x + 2,
                    abs.y + 2,
                    fg_def,
                    &node.text,
                    Some(vis),
                );
            }
        }
    }
    if win_active && !a11y.high_contrast && !node.is_disabled() {
        let (px, py) = interaction.pointer_pos;
        if interaction.pressed_node == Some(node.id) && abs.contains_point(px, py) {
            draw_node_interactive_overlay(target, abs, vis_clip, pal, true, scale_pct);
        } else if interaction.pressed_node.is_none() && interaction.hovered_node == Some(node.id) {
            draw_node_interactive_overlay(target, abs, vis_clip, pal, false, scale_pct);
        }
    }
    if win_active && node.focused && !node.is_disabled() {
        let show_ring = a11y.focus_ring
            && (interaction.focus_visible || a11y.high_contrast || node.role == Role::TextInput);
        if show_ring {
            draw_focus_ring(target, abs, vis_clip, pal.accent, a11y, scale_pct);
        }
        if node.role == Role::TextInput {
            let pos = if interaction.caret_node == Some(node.id) {
                interaction.caret_pos
            } else {
                node.value.chars().count()
            };
            let sel_all = interaction.select_all && interaction.caret_node == Some(node.id);
            draw_text_input_caret(
                target,
                typo,
                node,
                abs,
                vis_clip,
                pal,
                a11y,
                scale_pct,
                false,
                pos,
                interaction.caret_visible,
                sel_all,
            );
        }
    }
}
