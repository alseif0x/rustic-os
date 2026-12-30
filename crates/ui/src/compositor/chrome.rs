// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Aurora Forge v5 rounded window chrome and Proposal A (`Forge Capsules`)
//! renderer (`M91`).

use crate::color::{Color, blend_argb, div255_round};
use crate::draw::{
    blend_argb_cov, blit_rounded, draw_top_specular_rim, fill_rounded_rect_clipped,
    fill_rounded_rect_corners, stroke_rounded_rect_corners, walk_rounded_rect,
};
use crate::glyph_atlas::{FontFamily, FontWeight, TypographyEngine};
use crate::icons::{IconAtlas, IconId, MAX_ICON_SIZE_PX, MIN_ICON_SIZE_PX};
use crate::shadow::{ShadowCache, ShadowElevation};
use crate::surface::{Rect, Surface};

use super::shell_theme::{ShellPalette, WindowControlsSide, dp};
use super::{
    ChromeButton, WIN_FLAG_FRAMELESS, WIN_FLAG_FULLSCREEN, WIN_FLAG_OVERLAY, Window, WindowChrome,
};

/// Corner rounding and elevation state for an Aurora Forge v5 window frame.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum WindowCornerMode {
    /// Floating window: all 4 corners rounded (`12dp`) with soft elevation drop shadow.
    #[default]
    Floating,
    /// Top-snapped / tiled window flush with top bar: `[0, 0, r, r]` corners.
    TopSnapped,
    /// Maximized window occupying full desktop width: `[0, 0, 0, 0]` corners, no shadow.
    Maximized,
}

/// Computes per-corner `[tl, tr, br, bl]` pixel radii for a window with `flags` and `mode`.
pub const fn v5_window_radii(flags: u8, mode: WindowCornerMode, scale_pct: u32) -> [u32; 4] {
    if (flags & WIN_FLAG_FULLSCREEN) != 0 {
        return [0; 4];
    }
    if (flags & WIN_FLAG_OVERLAY) != 0 {
        let r = dp(WindowChrome::V5_OVERLAY_CORNER_RADIUS, scale_pct);
        return [r; 4];
    }
    let r = dp(WindowChrome::V5_CORNER_RADIUS, scale_pct);
    match mode {
        WindowCornerMode::Maximized => [0; 4],
        WindowCornerMode::TopSnapped => [0, 0, r, r],
        WindowCornerMode::Floating => [r; 4],
    }
}

/// Computes the Aurora Forge v5 client content rectangle for a window with `flags` at `scale_pct`.
///
/// Frameless and fullscreen windows expose their full outer bounds as client space;
/// standard decorated windows inset below the `34dp` title bar and `1px` border.
pub const fn v5_client_rect(bounds: Rect, flags: u8, scale_pct: u32) -> Rect {
    if (flags & (WIN_FLAG_FRAMELESS | WIN_FLAG_FULLSCREEN)) != 0 {
        bounds
    } else {
        WindowChrome::v5_client_rect(bounds, scale_pct)
    }
}

impl WindowChrome {
    /// Computes the Aurora Forge v5 client rectangle below the `34dp` title bar inside the 1px border.
    pub const fn v5_client_rect(bounds: Rect, scale_pct: u32) -> Rect {
        let bar = Self::v5_title_bar_rect(bounds, scale_pct);
        Rect::new(
            bounds.x.saturating_add(1),
            bounds.y.saturating_add_unsigned(bar.h),
            bounds.w.saturating_sub(2),
            bounds.h.saturating_sub(bar.h.saturating_add(1)),
        )
    }

    /// Computes the non-overlapping title-bar content area for app icon + title text, shifting
    /// cleanly clear of the Proposal A Forge Capsules on either `Right` or `Left`.
    pub const fn v5_title_content_rect(
        bounds: Rect,
        side: WindowControlsSide,
        scale_pct: u32,
    ) -> Rect {
        let bar = Self::v5_title_bar_rect(bounds, scale_pct);
        let pad = dp(10, scale_pct);
        let btns = Self::v5_button_rects(bounds, side, scale_pct);
        let (mut x0, mut x1) = (
            bar.x.saturating_add_unsigned(pad),
            bar.right().saturating_sub(pad as i32),
        );
        let mut i = 0;
        while i < 3 {
            let r = btns[i].1;
            if !r.is_empty() {
                match side {
                    WindowControlsSide::Right => {
                        let cand = r.x.saturating_sub(pad as i32);
                        if cand < x1 {
                            x1 = cand;
                        }
                    }
                    WindowControlsSide::Left => {
                        let cand = r.right().saturating_add_unsigned(pad);
                        if cand > x0 {
                            x0 = cand;
                        }
                    }
                }
            }
            i += 1;
        }
        Rect::new(x0, bar.y, if x1 > x0 { (x1 - x0) as u32 } else { 0 }, bar.h)
    }
}

struct FrameCtx<'a> {
    palette: &'a ShellPalette,
    win: &'a Window,
    is_active: bool,
    corner_mode: WindowCornerMode,
    side: WindowControlsSide,
    hovered_btn: Option<ChromeButton>,
    scale_pct: u32,
    clip: Rect,
}

/// Renders an Aurora Forge v5 window onto `surface`, resolving maximized vs top-snapped corners
/// from `is_maximized_or_top_snapped` and desktop surface width.
#[allow(clippy::too_many_arguments)]
pub fn render_v5_window(
    surface: &mut Surface,
    typography: &mut TypographyEngine,
    icons: &mut IconAtlas,
    shadow_cache: &mut ShadowCache,
    palette: &ShellPalette,
    win: &Window,
    is_active: bool,
    is_maximized_or_top_snapped: bool,
    side: WindowControlsSide,
    hovered_btn: Option<ChromeButton>,
    scale_pct: u32,
    clip: Rect,
) {
    let corner_mode = if !is_maximized_or_top_snapped {
        WindowCornerMode::Floating
    } else if win.bounds.w >= surface.width() {
        WindowCornerMode::Maximized
    } else {
        WindowCornerMode::TopSnapped
    };
    render_v5_window_with_mode(
        surface,
        typography,
        icons,
        shadow_cache,
        palette,
        win,
        is_active,
        corner_mode,
        side,
        hovered_btn,
        scale_pct,
        clip,
    );
}

/// Renders an Aurora Forge v5 window onto `surface` with an explicit [`WindowCornerMode`].
#[allow(clippy::too_many_arguments)]
pub fn render_v5_window_with_mode(
    surface: &mut Surface,
    typography: &mut TypographyEngine,
    icons: &mut IconAtlas,
    shadow_cache: &mut ShadowCache,
    palette: &ShellPalette,
    win: &Window,
    is_active: bool,
    corner_mode: WindowCornerMode,
    side: WindowControlsSide,
    hovered_btn: Option<ChromeButton>,
    scale_pct: u32,
    clip: Rect,
) {
    if win.bounds.is_empty() || clip.is_empty() || surface.bounds().intersect(clip).is_none() {
        return;
    }
    let ctx = FrameCtx {
        palette,
        win,
        is_active,
        corner_mode,
        side,
        hovered_btn,
        scale_pct,
        clip,
    };
    if (win.flags & WIN_FLAG_FULLSCREEN) != 0 {
        render_fullscreen(surface, &ctx);
    } else if (win.flags & (WIN_FLAG_FRAMELESS | WIN_FLAG_OVERLAY)) != 0 {
        render_frameless(surface, shadow_cache, &ctx);
    } else {
        render_decorated(surface, typography, icons, shadow_cache, &ctx);
    }
}

fn draw_cached_shadow(
    surface: &mut Surface,
    cache: &mut ShadowCache,
    bounds: Rect,
    corner_radius: u32,
    elevation: ShadowElevation,
    clip: Rect,
) {
    cache.select_or_bake(corner_radius, elevation);
    cache.draw(surface, bounds, clip);
}

fn draw_frame_rim(surface: &mut Surface, radii: [u32; 4], ctx: &FrameCtx<'_>) {
    let b = ctx.win.bounds;
    if b.w >= 3 && b.h >= 3 {
        let inner = Rect::new(
            b.x.saturating_add(1),
            b.y.saturating_add(1),
            b.w - 2,
            b.h - 2,
        );
        draw_top_specular_rim(
            surface,
            inner,
            radii.map(|r| r.saturating_sub(1)),
            ctx.palette.specular_top,
            ctx.clip,
        );
    }
    let border = if ctx.is_active {
        ctx.palette.border_active
    } else {
        ctx.palette.border_inactive
    };
    stroke_rounded_rect_corners(surface, b, radii, 1, border, ctx.clip);
}

fn render_fullscreen(surface: &mut Surface, ctx: &FrameCtx<'_>) {
    let Some(vis) = ctx.win.bounds.intersect(ctx.clip) else {
        return;
    };
    let needs_bg = ctx
        .win
        .client_surface
        .as_ref()
        .is_none_or(|c| c.width() < ctx.win.bounds.w || c.height() < ctx.win.bounds.h);
    if needs_bg {
        surface.fill_rect(vis, ctx.palette.window_bg);
    }
    if let Some(ref client) = ctx.win.client_surface {
        surface.blit(ctx.win.bounds.x, ctx.win.bounds.y, client, Some(vis));
    }
}

fn render_frameless(surface: &mut Surface, shadow_cache: &mut ShadowCache, ctx: &FrameCtx<'_>) {
    let b = ctx.win.bounds;
    let radii = v5_window_radii(ctx.win.flags, ctx.corner_mode, ctx.scale_pct);
    if (ctx.win.flags & WIN_FLAG_OVERLAY) != 0 {
        let r = dp(WindowChrome::V5_OVERLAY_CORNER_RADIUS, ctx.scale_pct);
        draw_cached_shadow(
            surface,
            shadow_cache,
            b,
            r,
            ShadowElevation::Floating,
            ctx.clip,
        );
    } else if ctx.corner_mode == WindowCornerMode::Floating {
        let r = dp(WindowChrome::V5_CORNER_RADIUS, ctx.scale_pct);
        let elev = if ctx.is_active {
            ShadowElevation::ActiveWindow
        } else {
            ShadowElevation::Window
        };
        draw_cached_shadow(surface, shadow_cache, b, r, elev, ctx.clip);
    }
    if b.intersect(ctx.clip).is_none() {
        return;
    }
    fill_rounded_rect_corners(surface, b, radii, ctx.palette.window_bg, ctx.clip);
    if let Some(ref client) = ctx.win.client_surface {
        blit_client_rounded(surface, client, b, radii, ctx.clip);
    }
    draw_frame_rim(surface, radii, ctx);
}

fn render_decorated(
    surface: &mut Surface,
    typography: &mut TypographyEngine,
    icons: &mut IconAtlas,
    shadow_cache: &mut ShadowCache,
    ctx: &FrameCtx<'_>,
) {
    let b = ctx.win.bounds;
    let radii = v5_window_radii(ctx.win.flags, ctx.corner_mode, ctx.scale_pct);
    if ctx.corner_mode == WindowCornerMode::Floating {
        let r = dp(WindowChrome::V5_CORNER_RADIUS, ctx.scale_pct);
        let elev = if ctx.is_active {
            ShadowElevation::ActiveWindow
        } else {
            ShadowElevation::Window
        };
        draw_cached_shadow(surface, shadow_cache, b, r, elev, ctx.clip);
    }
    if b.intersect(ctx.clip).is_none() {
        return;
    }

    fill_rounded_rect_corners(surface, b, radii, ctx.palette.window_bg, ctx.clip);

    let title_bar = WindowChrome::v5_title_bar_rect(b, ctx.scale_pct);
    if !title_bar.is_empty() {
        let header_bg = if ctx.is_active {
            ctx.palette.title_active
        } else {
            ctx.palette.title_inactive
        };
        fill_rounded_rect_corners(
            surface,
            title_bar,
            [radii[0], radii[1], 0, 0],
            header_bg,
            ctx.clip,
        );
        if title_bar.h >= 2 && title_bar.w > 2 {
            let div = Rect::new(
                title_bar.x.saturating_add(1),
                title_bar.bottom().saturating_sub(1),
                title_bar.w - 2,
                1,
            );
            if let Some(vis_div) = div.intersect(ctx.clip) {
                let a = div255_round(ctx.palette.border_inactive.a as u32 * 140);
                surface.fill_rect(vis_div, ctx.palette.border_inactive.with_alpha(a));
            }
        }
    }

    let client_rect = if ctx.corner_mode == WindowCornerMode::Maximized {
        Rect::new(
            b.x,
            b.y.saturating_add_unsigned(title_bar.h),
            b.w,
            b.h.saturating_sub(title_bar.h),
        )
    } else {
        WindowChrome::v5_client_rect(b, ctx.scale_pct)
    };
    if !client_rect.is_empty()
        && let Some(ref client) = ctx.win.client_surface
    {
        let cr = [0, 0, radii[2].saturating_sub(1), radii[3].saturating_sub(1)];
        blit_client_rounded(surface, client, client_rect, cr, ctx.clip);
    }

    render_title_content(surface, typography, icons, ctx);
    render_forge_capsules(surface, icons, ctx);

    if ctx.corner_mode != WindowCornerMode::Maximized {
        draw_frame_rim(surface, radii, ctx);
    }
}

fn render_title_content(
    surface: &mut Surface,
    typography: &mut TypographyEngine,
    icons: &mut IconAtlas,
    ctx: &FrameCtx<'_>,
) {
    let content = WindowChrome::v5_title_content_rect(ctx.win.bounds, ctx.side, ctx.scale_pct);
    let Some(title_clip) = content.intersect(ctx.clip) else {
        return;
    };
    if content.w < 8 || content.h < 8 {
        return;
    }

    let icon_sz = dp(16, ctx.scale_pct).clamp(MIN_ICON_SIZE_PX, MAX_ICON_SIZE_PX);
    let icon_gap = dp(8, ctx.scale_pct);
    let text_x = if content.w >= icon_sz.saturating_add(icon_gap).saturating_add(12) {
        let icon_y = content
            .y
            .saturating_add_unsigned(content.h.saturating_sub(icon_sz) / 2);
        let icon_fg = if ctx.is_active {
            ctx.palette.accent
        } else {
            ctx.palette.text_muted
        };
        icons.draw_icon(
            surface,
            WindowChrome::app_icon_for_title(&ctx.win.title),
            content.x,
            icon_y,
            icon_sz,
            icon_fg,
            title_clip,
        );
        content
            .x
            .saturating_add_unsigned(icon_sz.saturating_add(icon_gap))
    } else {
        content.x
    };

    let avail_w = content.right().saturating_sub(text_x);
    if avail_w <= 0 || ctx.win.title.is_empty() {
        return;
    }
    let Some(text_clip) =
        Rect::new(text_x, content.y, avail_w as u32, content.h).intersect(title_clip)
    else {
        return;
    };
    let font_px = dp(13, ctx.scale_pct).min(content.h.saturating_sub(6).max(8));
    let text_y = content
        .y
        .saturating_add_unsigned(typography.vertical_center_y(
            FontFamily::Sans,
            font_px,
            0,
            content.h,
        ));
    let fg = if ctx.is_active {
        ctx.palette.text_primary
    } else {
        ctx.palette.text_muted
    };
    let _ = typography.draw_text_weighted(
        surface,
        FontFamily::Sans,
        FontWeight::Medium,
        font_px,
        text_x,
        text_y,
        &ctx.win.title,
        fg,
        Some(text_clip),
    );
}

fn render_forge_capsules(surface: &mut Surface, icons: &mut IconAtlas, ctx: &FrameCtx<'_>) {
    let capsule_r = dp(WindowChrome::V5_CAPSULE_RADIUS, ctx.scale_pct);
    let glyph_sz = dp(12, ctx.scale_pct).clamp(MIN_ICON_SIZE_PX, MAX_ICON_SIZE_PX);
    let max_icon =
        ctx.win.restore_bounds.is_some() || ctx.corner_mode == WindowCornerMode::Maximized;

    for (btn, rect) in WindowChrome::v5_button_rects(ctx.win.bounds, ctx.side, ctx.scale_pct) {
        let Some(btn_clip) = rect.intersect(ctx.clip) else {
            continue;
        };
        let (pill_bg, glyph_fg) = capsule_colors(
            ctx.palette,
            btn,
            ctx.is_active,
            ctx.hovered_btn == Some(btn),
        );
        fill_rounded_rect_clipped(surface, rect, capsule_r, pill_bg, ctx.clip);

        let icon = match btn {
            ChromeButton::Minimize => IconId::Minimize,
            ChromeButton::Maximize if max_icon => IconId::Restore,
            ChromeButton::Maximize => IconId::Maximize,
            ChromeButton::Close => IconId::Close,
        };
        let gx = rect
            .x
            .saturating_add_unsigned(rect.w.saturating_sub(glyph_sz) / 2);
        let gy = rect
            .y
            .saturating_add_unsigned(rect.h.saturating_sub(glyph_sz) / 2);
        icons.draw_icon(surface, icon, gx, gy, glyph_sz, glyph_fg, btn_clip);
    }
}

const fn capsule_colors(
    palette: &ShellPalette,
    btn: ChromeButton,
    is_active: bool,
    is_hovered: bool,
) -> (Color, Color) {
    if is_hovered {
        match btn {
            ChromeButton::Minimize => (palette.capsule_hover, palette.text_primary),
            ChromeButton::Maximize => (palette.accent_subtle, palette.accent),
            ChromeButton::Close => (palette.capsule_close_hover, Color::WHITE),
        }
    } else if is_active {
        (palette.capsule_bg, palette.text_secondary)
    } else {
        // Inactive windows mute Forge Capsules to 40% opacity (`102 / 255 ≈ 40%`).
        let bg = palette
            .capsule_bg
            .with_alpha(div255_round(palette.capsule_bg.a as u32 * 102));
        let fg = palette
            .text_secondary
            .with_alpha(div255_round(palette.text_secondary.a as u32 * 102));
        (bg, fg)
    }
}

fn blit_client_rounded(
    dst: &mut Surface,
    src: &Surface,
    target: Rect,
    radii: [u32; 4],
    clip: Rect,
) {
    let Some(vis_clip) = target.intersect(clip) else {
        return;
    };
    if target.x >= 0 && target.y >= 0 && src.width() == target.w && src.height() == target.h {
        blit_rounded(dst, src, target.x as u32, target.y as u32, radii, vis_clip);
        return;
    }

    let (src_w, src_h) = (src.width(), src.height());
    if src_w == 0 || src_h == 0 {
        return;
    }
    let (src_stride, src_px) = (src_w as usize, src.pixels());
    walk_rounded_rect(
        dst,
        target,
        radii,
        vis_clip,
        |dst_span, lx0, ly, _, _| {
            if ly >= src_h || lx0 >= src_w {
                return;
            }
            let n = dst_span.len().min((src_w - lx0) as usize);
            let s0 = (ly as usize) * src_stride + lx0 as usize;
            let src_span = &src_px[s0..s0 + n];
            if src_span.iter().all(|&p| (p >> 24) == 0xFF) {
                dst_span[..n].copy_from_slice(src_span);
            } else {
                for (d, &s) in dst_span[..n].iter_mut().zip(src_span) {
                    if (s >> 24) == 0xFF {
                        *d = s;
                    } else if (s >> 24) != 0 {
                        *d = blend_argb(s, *d);
                    }
                }
            }
        },
        |dst_px, lx, ly, _, _, cov| {
            if lx < src_w && ly < src_h {
                blend_argb_cov(
                    dst_px,
                    src_px[(ly as usize) * src_stride + lx as usize],
                    cov,
                );
            }
        },
    );
}
