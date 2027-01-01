// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Aurora Forge v5 rounded window chrome and Proposal A (`Forge Capsules`)
//! renderer (`M91`).

use crate::color::{Color, blend_argb, div255_round};
use crate::draw::{
    blend_argb_cov, blit_rounded, draw_top_specular_rim, fill_rounded_rect_clipped,
    fill_rounded_rect_corners, span_all_opaque, stroke_rounded_rect_corners, walk_rounded_rect,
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
    } else if super::chrome_csd::is_unified_header(flags) {
        super::chrome_csd::csd_client_rect(bounds, false)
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

pub(super) struct FrameCtx<'a> {
    pub(super) palette: &'a ShellPalette,
    pub(super) win: &'a Window,
    pub(super) is_active: bool,
    pub(super) corner_mode: WindowCornerMode,
    pub(super) side: WindowControlsSide,
    pub(super) hovered_btn: Option<ChromeButton>,
    pub(super) scale_pct: u32,
    pub(super) client_opaque: bool,
    pub(super) scale_client: bool,
    pub(super) clip: Rect,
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
    render_v5_window_with_mode_opt(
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
        false,
        false,
        clip,
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_v5_window_with_mode_opt(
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
    client_opaque: bool,
    scale_client: bool,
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
        client_opaque,
        scale_client,
        clip,
    };
    if (win.flags & WIN_FLAG_FULLSCREEN) != 0 {
        render_fullscreen(surface, &ctx);
    } else if (win.flags & (WIN_FLAG_FRAMELESS | WIN_FLAG_OVERLAY)) != 0 {
        render_frameless(surface, shadow_cache, &ctx);
    } else if super::chrome_csd::is_unified_header(win.flags) {
        super::chrome_csd::render_csd_window(surface, icons, shadow_cache, &ctx);
    } else {
        render_decorated(surface, typography, icons, shadow_cache, &ctx);
    }
}

pub(super) fn draw_cached_shadow(
    surface: &mut Surface,
    cache: &mut ShadowCache,
    bounds: Rect,
    corner_radius: u32,
    elevation: ShadowElevation,
    scale_pct: u32,
    clip: Rect,
) {
    let ds = ((scale_pct + 50) / 100).clamp(1, 2) as u8;
    cache.select_or_bake_scaled(corner_radius, elevation, ds);
    cache.draw(surface, bounds, clip);
}

pub(super) fn draw_frame_rim(surface: &mut Surface, radii: [u32; 4], ctx: &FrameCtx<'_>) {
    let b = ctx.win.bounds;
    if b.w >= 3 && b.h >= 3 {
        let inner = Rect::new(
            b.x.saturating_add(1),
            b.y.saturating_add(1),
            b.w - 2,
            b.h - 2,
        );
        let spec = if ctx.is_active {
            ctx.palette.specular_top
        } else {
            ctx.palette
                .specular_top
                .with_alpha(div255_round(ctx.palette.specular_top.a as u32 * 110))
        };
        draw_top_specular_rim(
            surface,
            inner,
            radii.map(|r| r.saturating_sub(1)),
            spec,
            ctx.clip,
        );
    }
    let border = if ctx.is_active {
        ctx.palette.border_active
    } else {
        ctx.palette.border_inactive
    };
    stroke_rounded_rect_corners(surface, b, radii, dp(1, ctx.scale_pct), border, ctx.clip);
}

fn fill_titlebar_gradient_corners(
    surface: &mut Surface,
    rect: Rect,
    radii: [u32; 4],
    top: Color,
    bottom: Color,
    clip: Rect,
) {
    let h_den = rect.h.saturating_sub(1).max(1);
    walk_rounded_rect(
        surface,
        rect,
        radii,
        clip,
        |span, _, ly, _, _| {
            let t = ((ly.saturating_mul(255) + h_den / 2) / h_den).min(255) as u8;
            let c = top.lerp(bottom, t);
            if c.a == 255 {
                span.fill(c.to_argb_u32());
            } else {
                let argb = c.to_argb_u32();
                for px in span.iter_mut() {
                    *px = blend_argb(argb, *px);
                }
            }
        },
        |px, _, ly, _, _, cov| {
            let t = ((ly.saturating_mul(255) + h_den / 2) / h_den).min(255) as u8;
            let c = top.lerp(bottom, t);
            blend_argb_cov(px, c.to_argb_u32(), cov);
        },
    );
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
            ctx.scale_pct,
            ctx.clip,
        );
    } else if ctx.corner_mode == WindowCornerMode::Floating {
        let r = dp(WindowChrome::V5_CORNER_RADIUS, ctx.scale_pct);
        let elev = if ctx.is_active {
            ShadowElevation::ActiveWindow
        } else {
            ShadowElevation::Window
        };
        draw_cached_shadow(surface, shadow_cache, b, r, elev, ctx.scale_pct, ctx.clip);
    }
    if b.intersect(ctx.clip).is_none() {
        return;
    }
    fill_rounded_rect_corners(surface, b, radii, ctx.palette.window_bg, ctx.clip);
    if let Some(ref client) = ctx.win.client_surface {
        blit_client_rounded(
            surface,
            client,
            b,
            radii,
            ctx.client_opaque,
            ctx.scale_client,
            ctx.clip,
        );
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
        draw_cached_shadow(surface, shadow_cache, b, r, elev, ctx.scale_pct, ctx.clip);
    }
    if b.intersect(ctx.clip).is_none() {
        return;
    }

    let title_bar = WindowChrome::v5_title_bar_rect(b, ctx.scale_pct);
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
    let client_covers = ctx.client_opaque
        && !ctx.scale_client
        && !client_rect.is_empty()
        && ctx
            .win
            .client_surface
            .as_ref()
            .is_some_and(|c| c.width() >= client_rect.w && c.height() >= client_rect.h);
    if client_covers {
        // Paint `window_bg` only outside the opaque interior client rows so rounded corners,
        // 1px outer borders, and title-bar anti-aliasing stay bit-for-bit identical while
        // avoiding a redundant full-window fill before blitting the opaque client surface.
        let br_max = radii[2].max(radii[3]);
        if !title_bar.is_empty()
            && let Some(top_clip) = title_bar.intersect(ctx.clip)
        {
            fill_rounded_rect_corners(surface, b, radii, ctx.palette.window_bg, top_clip);
        }
        let mid_h = client_rect.h.saturating_sub(br_max);
        if mid_h > 0 && ctx.corner_mode != WindowCornerMode::Maximized {
            if let Some(left_edge) = Rect::new(b.x, client_rect.y, 1, mid_h).intersect(ctx.clip) {
                surface.fill_rect(left_edge, ctx.palette.window_bg);
            }
            if b.w >= 2
                && let Some(right_edge) =
                    Rect::new(b.right() - 1, client_rect.y, 1, mid_h).intersect(ctx.clip)
            {
                surface.fill_rect(right_edge, ctx.palette.window_bg);
            }
        }
        let bot_y = client_rect.y.saturating_add_unsigned(mid_h);
        let bot_h = b.bottom().saturating_sub(bot_y).max(0) as u32;
        if bot_h > 0
            && let Some(bot_clip) = Rect::new(b.x, bot_y, b.w, bot_h).intersect(ctx.clip)
        {
            fill_rounded_rect_corners(surface, b, radii, ctx.palette.window_bg, bot_clip);
        }
    } else {
        fill_rounded_rect_corners(surface, b, radii, ctx.palette.window_bg, ctx.clip);
    }

    if !title_bar.is_empty() && title_bar.intersect(ctx.clip).is_some() {
        if ctx.is_active && !ctx.palette.is_high_contrast() {
            // Subtle vertical sheen on active titlebar (lighter top -> deeper bottom)
            // clearly distinguishable from matte flat inactive titlebars.
            let top_c = ctx.palette.title_active.lighten(10);
            let bot_c = ctx.palette.title_active.darken(10);
            fill_titlebar_gradient_corners(
                surface,
                title_bar,
                [radii[0], radii[1], 0, 0],
                top_c,
                bot_c,
                ctx.clip,
            );
            if ctx.corner_mode == WindowCornerMode::Maximized
                && title_bar.h >= 2
                && let Some(spec_vis) =
                    Rect::new(title_bar.x, title_bar.y, title_bar.w, 1).intersect(ctx.clip)
            {
                let spec_argb = ctx.palette.specular_top.to_argb_u32();
                let stride = surface.width() as usize;
                let pixels = surface.pixels_mut();
                let row_off = (spec_vis.y as usize) * stride + (spec_vis.x as usize);
                for px in &mut pixels[row_off..row_off + spec_vis.w as usize] {
                    *px = blend_argb(spec_argb, *px);
                }
            }
        } else {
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
        }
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

    if !client_rect.is_empty()
        && let Some(ref client) = ctx.win.client_surface
    {
        let cr = [0, 0, radii[2].saturating_sub(1), radii[3].saturating_sub(1)];
        blit_client_rounded(
            surface,
            client,
            client_rect,
            cr,
            ctx.client_opaque,
            ctx.scale_client,
            ctx.clip,
        );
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
    if ctx.win.bounds.w < dp(120, ctx.scale_pct) || ctx.win.bounds.h < dp(48, ctx.scale_pct) {
        return;
    }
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
    let btns = WindowChrome::v5_button_rects(ctx.win.bounds, ctx.side, ctx.scale_pct);
    render_forge_capsules_rects(surface, icons, ctx, btns);
}

pub(super) fn render_forge_capsules_rects(
    surface: &mut Surface,
    icons: &mut IconAtlas,
    ctx: &FrameCtx<'_>,
    btns: [(ChromeButton, Rect); 3],
) {
    // Avoid cropped/squished Forge Capsules while shrinking toward the Dock during minimize/restore springs.
    if ctx.win.bounds.w < dp(120, ctx.scale_pct) || ctx.win.bounds.h < dp(48, ctx.scale_pct) {
        return;
    }
    let capsule_r = dp(WindowChrome::V5_CAPSULE_RADIUS, ctx.scale_pct);
    let glyph_sz = dp(12, ctx.scale_pct).clamp(MIN_ICON_SIZE_PX, MAX_ICON_SIZE_PX);
    let max_icon =
        ctx.win.restore_bounds.is_some() || ctx.corner_mode == WindowCornerMode::Maximized;

    for (btn, rect) in btns {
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
        // Inactive windows mute Forge Capsules (40% in dark mode; 65% in Alabaster light mode for contrast).
        let alpha_scale = if palette.is_light() { 166 } else { 102 };
        let bg = palette
            .capsule_bg
            .with_alpha(div255_round(palette.capsule_bg.a as u32 * alpha_scale));
        let fg = palette
            .text_secondary
            .with_alpha(div255_round(palette.text_secondary.a as u32 * alpha_scale));
        (bg, fg)
    }
}

pub(super) fn blit_client_rounded(
    dst: &mut Surface,
    src: &Surface,
    target: Rect,
    radii: [u32; 4],
    client_opaque: bool,
    scale_to_fit: bool,
    clip: Rect,
) {
    let Some(vis_clip) = target
        .intersect(clip)
        .and_then(|r| r.intersect(dst.bounds()))
    else {
        return;
    };
    let (src_w, src_h) = (src.width(), src.height());
    if src_w == 0 || src_h == 0 || target.w == 0 || target.h == 0 {
        return;
    }
    let (src_stride, src_px) = (src_w as usize, src.pixels());

    // During spring animations (open/minimize/restore/snap), scale the client surface to fit
    // `target` cleanly instead of cropping at `(0, 0)` (zero division inside the pixel loop).
    if scale_to_fit && (src_w != target.w || src_h != target.h) {
        let x_step = ((u64::from(src_w)) << 16) / u64::from(target.w);
        let y_step = ((u64::from(src_h)) << 16) / u64::from(target.h);
        let max_sx = (src_w - 1) as usize;
        let max_sy = (src_h - 1) as usize;
        walk_rounded_rect(
            dst,
            target,
            radii,
            vis_clip,
            |dst_span, lx0, ly, _, _| {
                let sy = (((u64::from(ly) * y_step) >> 16) as usize).min(max_sy);
                let row_off = sy * src_stride;
                let mut fx = u64::from(lx0) * x_step;
                if client_opaque {
                    for d in dst_span.iter_mut() {
                        let sx = ((fx >> 16) as usize).min(max_sx);
                        *d = src_px[row_off + sx];
                        fx += x_step;
                    }
                } else {
                    for d in dst_span.iter_mut() {
                        let sx = ((fx >> 16) as usize).min(max_sx);
                        let s = src_px[row_off + sx];
                        if (s >> 24) == 0xFF {
                            *d = s;
                        } else if (s >> 24) != 0 {
                            *d = blend_argb(s, *d);
                        }
                        fx += x_step;
                    }
                }
            },
            |dst_px, lx, ly, _, _, cov| {
                let sx = (((u64::from(lx) * x_step) >> 16) as usize).min(max_sx);
                let sy = (((u64::from(ly) * y_step) >> 16) as usize).min(max_sy);
                blend_argb_cov(dst_px, src_px[sy * src_stride + sx], cov);
            },
        );
        return;
    }

    // Fast path for verified opaque client surfaces with square top corners (all decorated
    // windows): direct row-by-row `copy_from_slice` across every row above the bottom corner
    // radii, with zero alpha scanning and zero rounded-corner SDF math.
    let top_r = radii[0].max(radii[1]);
    let bot_r = radii[2].max(radii[3]);
    let mut rem_clip = vis_clip;
    if client_opaque && top_r == 0 && target.h > bot_r {
        let straight_h = target.h - bot_r;
        let straight_rect = Rect::new(
            target.x,
            target.y,
            target.w.min(src_w),
            straight_h.min(src_h),
        );
        if let Some(sv) = straight_rect.intersect(vis_clip) {
            let dst_stride = dst.width() as usize;
            let dst_px = dst.pixels_mut();
            let cols = sv.w as usize;
            let src_x0 = (sv.x - target.x) as usize;
            let src_y0 = (sv.y - target.y) as usize;
            let dst_x0 = sv.x as usize;
            let dst_y0 = sv.y as usize;
            for row in 0..(sv.h as usize) {
                let s0 = (src_y0 + row) * src_stride + src_x0;
                let d0 = (dst_y0 + row) * dst_stride + dst_x0;
                dst_px[d0..d0 + cols].copy_from_slice(&src_px[s0..s0 + cols]);
            }
            if bot_r == 0 && src_w >= target.w && src_h >= target.h {
                return;
            }
            let next_y = target.y.saturating_add_unsigned(straight_h);
            let next_bot = vis_clip.bottom();
            if next_y >= next_bot {
                return;
            }
            rem_clip = Rect::new(
                vis_clip.x,
                next_y.max(vis_clip.y),
                vis_clip.w,
                (next_bot - next_y.max(vis_clip.y)) as u32,
            );
        }
    }

    if !client_opaque && target.x >= 0 && target.y >= 0 && src_w == target.w && src_h == target.h {
        blit_rounded(dst, src, target.x as u32, target.y as u32, radii, rem_clip);
        return;
    }

    walk_rounded_rect(
        dst,
        target,
        radii,
        rem_clip,
        |dst_span, lx0, ly, _, _| {
            if ly >= src_h || lx0 >= src_w {
                return;
            }
            let n = dst_span.len().min((src_w - lx0) as usize);
            let s0 = (ly as usize) * src_stride + lx0 as usize;
            let src_span = &src_px[s0..s0 + n];
            if client_opaque || span_all_opaque(src_span) {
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
