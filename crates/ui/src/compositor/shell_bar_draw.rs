// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 frosted shell bar widget painters (`M91`): glass surfaces, workspace dots,
//! monochrome vector tray icons + live battery bar, squircle app tiles, and hover tooltips.

use alloc::format;
use alloc::string::String;

use crate::color::Color;
use crate::draw::{
    fill_circle, fill_rounded_rect_clipped, fill_rounded_rect_corners, stroke_rounded_rect,
    stroke_rounded_rect_corners,
};
use crate::glyph_atlas::{FontFamily, FontWeight};
use crate::icons::{IconId, MAX_ICON_SIZE_PX, MIN_ICON_SIZE_PX};
use crate::shadow::ShadowElevation;
use crate::surface::Rect;

use super::render::{month_short_name, split_status_clock};
use super::shell_bar::{
    DOCK_PINNED_APPS, DockTiles, FloatingDockLayout, TRAY_COUNT, pinned_index_for_window,
};
use super::shell_theme::{ShellPalette, dp};
use super::{
    Desktop, PowerStatus, ShellOverlayKind, TrayPopup, WIN_FLAG_FULLSCREEN, WIN_FLAG_OVERLAY,
    WindowChrome,
};

pub(super) fn draw_centered_icon(
    desktop: &mut Desktop,
    rect: Rect,
    icon: IconId,
    sz: u32,
    fg: Color,
) {
    let clip = desktop.surface.bounds();
    draw_centered_icon_clipped(desktop, rect, icon, sz, fg, clip);
}

pub(super) fn draw_centered_icon_clipped(
    desktop: &mut Desktop,
    rect: Rect,
    icon: IconId,
    sz: u32,
    fg: Color,
    clip: Rect,
) {
    let sz = sz.clamp(MIN_ICON_SIZE_PX, MAX_ICON_SIZE_PX);
    let ix = rect.x + (rect.w.saturating_sub(sz) / 2) as i32;
    let iy = rect.y + (rect.h.saturating_sub(sz) / 2) as i32;
    if Rect::new(ix, iy, sz, sz).intersect(clip).is_none() {
        return;
    }
    desktop
        .icon_atlas
        .draw_icon(&mut desktop.surface, icon, ix, iy, sz, fg, clip);
}

pub(super) fn draw_glass_surface(
    desktop: &mut Desktop,
    rect: Rect,
    radii: [u32; 4],
    shadow: Option<ShadowElevation>,
    palette: &ShellPalette,
) {
    let clip = desktop.surface.bounds();
    draw_glass_surface_clipped(desktop, rect, radii, shadow, palette, clip);
}

pub(super) fn draw_glass_surface_clipped(
    desktop: &mut Desktop,
    rect: Rect,
    radii: [u32; 4],
    shadow: Option<ShadowElevation>,
    palette: &ShellPalette,
    clip: Rect,
) {
    let ds = desktop.display_scale();
    if let Some(elev) = shadow
        && !desktop.a11y.high_contrast
        && elev
            .expand_bounds_scaled(rect, ds)
            .intersect(clip)
            .is_some()
    {
        let r = radii[0].min(128);
        desktop.shadow_cache.select_or_bake_scaled(r, elev, ds);
        desktop.shadow_cache.draw(&mut desktop.surface, rect, clip);
    }
    if rect.intersect(clip).is_none() {
        return;
    }
    if !desktop.a11y.high_contrast
        && let Some(ref blur) = desktop.wallpaper_blur
    {
        blur.blit_glass_region(
            &mut desktop.surface,
            rect,
            radii,
            palette.glass_tint,
            palette.specular_top,
            clip,
        );
    } else {
        fill_rounded_rect_corners(&mut desktop.surface, rect, radii, palette.glass_tint, clip);
    }
    let s = desktop.chrome_scale_pct();
    let bw = if desktop.a11y.high_contrast {
        dp(2, s)
    } else {
        dp(1, s)
    };
    stroke_rounded_rect_corners(
        &mut desktop.surface,
        rect,
        radii,
        bw,
        palette.glass_border,
        clip,
    );
}

pub(super) fn draw_ws_dots_clipped(
    desktop: &mut Desktop,
    dots: [Rect; 4],
    palette: &ShellPalette,
    s: u32,
    clip: Rect,
) {
    let dot_h = dp(6, s).max(2);
    let dot_r = (dot_h / 2).max(1);
    for (ws, rect) in dots.into_iter().enumerate() {
        if rect.is_empty() || rect.intersect(clip).is_none() {
            continue;
        }
        let hov = rect.contains_point(desktop.pointer.x, desktop.pointer.y);
        if hov {
            fill_rounded_rect_clipped(
                &mut desktop.surface,
                rect,
                dp(5, s),
                palette.capsule_hover,
                clip,
            );
        }
        let cy = rect.y + (rect.h / 2) as i32;
        if ws as u8 == desktop.active_workspace {
            let pill = Rect::new(rect.x, cy - (dot_h / 2) as i32, rect.w, dot_h);
            fill_rounded_rect_clipped(&mut desktop.surface, pill, dot_r, palette.accent, clip);
        } else {
            let has_win = desktop.windows.iter().any(|w| w.workspace == ws as u8);
            let fg = if hov {
                palette.text_primary
            } else if has_win {
                palette.text_secondary
            } else {
                palette
                    .text_muted
                    .with_alpha(if palette.is_light() { 200 } else { 130 })
            };
            fill_circle(
                &mut desktop.surface,
                rect.x + (rect.w / 2) as i32,
                cy,
                dot_r,
                fg,
                clip,
            );
        }
    }
}

pub(super) fn draw_tiling_pill_clipped(
    desktop: &mut Desktop,
    rect: Rect,
    palette: &ShellPalette,
    s: u32,
    clip: Rect,
) {
    if rect.is_empty() || rect.intersect(clip).is_none() {
        return;
    }
    let r = (rect.h / 2).max(dp(6, s));
    let hov = rect.contains_point(desktop.pointer.x, desktop.pointer.y);
    let bg = if hov {
        palette.accent
    } else {
        palette.accent_subtle
    };
    let fg = if hov { Color::WHITE } else { palette.accent };
    fill_rounded_rect_clipped(&mut desktop.surface, rect, r, bg, clip);
    if desktop.a11y.high_contrast {
        stroke_rounded_rect(
            &mut desktop.surface,
            rect,
            r,
            dp(1, s),
            palette.glass_border,
            clip,
        );
    }
    let icon_sz = dp(12, s);
    let ix = rect.x + dp(5, s) as i32;
    draw_centered_icon_clipped(
        desktop,
        Rect::new(ix, rect.y, icon_sz, rect.h),
        IconId::Tiling,
        icon_sz,
        fg,
        clip,
    );
    let tx = ix + (icon_sz + dp(3, s)) as i32;
    let tw = rect.right().saturating_sub(tx + dp(4, s) as i32).max(0) as u32;
    if tw >= 8
        && let Some(tclip) = Rect::new(tx, rect.y, tw, rect.h).intersect(clip)
    {
        let px = dp(10, s).min(rect.h.saturating_sub(4).max(8));
        let ty = rect.y
            + desktop
                .typography
                .vertical_center_y(FontFamily::Sans, px, 0, rect.h) as i32;
        let _ = desktop.typography.draw_text_weighted(
            &mut desktop.surface,
            FontFamily::Sans,
            FontWeight::Bold,
            px,
            tx,
            ty,
            "Tiling",
            fg,
            Some(tclip),
        );
    }
}

fn draw_battery_icon_clipped(
    desktop: &mut Desktop,
    rect: Rect,
    power: Option<PowerStatus>,
    pal: &ShellPalette,
    s: u32,
    clip: Rect,
) {
    if rect.intersect(clip).is_none() {
        return;
    }
    let Some(pwr) = power else {
        draw_centered_icon_clipped(
            desktop,
            rect,
            IconId::Battery,
            dp(15, s),
            pal.text_secondary,
            clip,
        );
        return;
    };
    let icon_rect = if pwr.battery_present && rect.w >= dp(46, s) {
        let icon_w = dp(26, s);
        let text_w = rect.w.saturating_sub(icon_w + dp(2, s));
        let pct_label = format!("{}%", pwr.battery_pct.min(100));
        let fpx = dp(11, s).min(rect.h.saturating_sub(4).max(8));
        let (tw, _) = desktop.typography.measure_text_weighted(
            FontFamily::Sans,
            FontWeight::Medium,
            fpx,
            &pct_label,
        );
        let tx = rect.x + (text_w.saturating_sub(tw) / 2) as i32 + dp(2, s) as i32;
        let ty = rect.y
            + desktop
                .typography
                .vertical_center_y(FontFamily::Sans, fpx, 0, rect.h) as i32;
        let fg = if !pwr.ac_online && pwr.battery_pct < 20 {
            pal.danger
        } else {
            pal.text_primary
        };
        if let Some(tclip) = Rect::new(rect.x, rect.y, text_w + dp(2, s), rect.h).intersect(clip) {
            let _ = desktop.typography.draw_text_weighted(
                &mut desktop.surface,
                FontFamily::Sans,
                FontWeight::Medium,
                fpx,
                tx,
                ty,
                &pct_label,
                fg,
                Some(tclip),
            );
        }
        Rect::new(rect.right() - icon_w as i32, rect.y, icon_w, rect.h)
    } else {
        rect
    };
    let bw = dp(18, s).min(icon_rect.w.saturating_sub(4).max(8));
    let bh = dp(10, s).min(icon_rect.h.saturating_sub(4).max(6));
    let (cw, ch) = (dp(2, s).max(1), (bh / 2).max(2));
    let bx = icon_rect.x + (icon_rect.w.saturating_sub(bw + cw + 1) / 2) as i32;
    let by = icon_rect.y + (icon_rect.h.saturating_sub(bh) / 2) as i32;
    let body = Rect::new(bx, by, bw, bh);
    stroke_rounded_rect(
        &mut desktop.surface,
        body,
        dp(2, s),
        dp(1, s),
        pal.text_primary,
        clip,
    );
    if let Some(cap) =
        Rect::new(body.right() + 1, by + (bh - ch) as i32 / 2, cw, ch).intersect(clip)
    {
        desktop.surface.fill_rect(cap, pal.text_primary);
    }
    let fill = if pwr.ac_online || pwr.battery_pct >= 50 {
        pal.success
    } else if pwr.battery_pct >= 20 {
        pal.warn
    } else {
        pal.danger
    };
    let (iw, ih) = (bw.saturating_sub(4), bh.saturating_sub(4));
    if iw > 0 && ih > 0 {
        let pct = u32::from(pwr.battery_pct.min(100));
        let fw = if pct > 0 {
            (((pct * iw) + 50) / 100).clamp(1, iw)
        } else {
            0
        };
        if fw > 0
            && let Some(bar_vis) = Rect::new(bx + 2, by + 2, fw, ih).intersect(clip)
        {
            desktop.surface.fill_rect(bar_vis, fill);
        }
        if pwr.ac_online && bw >= 10 && bh >= 6 {
            let d = dp(2, s).max(2);
            if let Some(dot_vis) =
                Rect::new(bx + (bw - d) as i32 / 2, by + (bh - d) as i32 / 2, d, d).intersect(clip)
            {
                desktop.surface.fill_rect(dot_vis, pal.telemetry_cyan);
            }
        }
    }
}

pub(super) fn draw_tray_icons_clipped(
    desktop: &mut Desktop,
    tray: [Rect; TRAY_COUNT],
    pal: &ShellPalette,
    s: u32,
    clip: Rect,
) {
    let (sz, pill_r) = (dp(15, s), dp(6, s));
    for (idx, rect) in tray.into_iter().enumerate() {
        if rect.is_empty() || rect.intersect(clip).is_none() {
            continue;
        }
        let open_vol = idx == 2 && desktop.tray_popup == Some(TrayPopup::Volume);
        let open_cc = idx == 4 && desktop.m92.active_overlay == ShellOverlayKind::ControlCenter;
        let open_qam =
            idx == 5 && desktop.m92.active_overlay == ShellOverlayKind::QuickAccessDrawer;
        let is_open = open_vol || open_cc || open_qam;
        let hovered = rect.contains_point(desktop.pointer.x, desktop.pointer.y);
        if is_open || hovered {
            let bg = if is_open {
                pal.accent_subtle
            } else {
                pal.capsule_hover
            };
            fill_rounded_rect_clipped(&mut desktop.surface, rect, pill_r, bg, clip);
        }
        if idx == 3 {
            draw_battery_icon_clipped(desktop, rect, desktop.power_status, pal, s, clip);
            continue;
        }
        let icon = match idx {
            0 => IconId::ShieldCheck,
            1 => IconId::Wifi,
            2 if desktop.volume_pct == 0 => IconId::VolumeMute,
            2 => IconId::Volume,
            4 => IconId::Sliders,
            _ => IconId::MoreDots,
        };
        let t = desktop.m92.telemetry;
        let fg = if is_open {
            pal.accent
        } else if idx == 1 {
            if hovered || t.net_online || t.wifi_connected {
                pal.text_primary
            } else {
                pal.text_muted
            }
        } else if idx == 0 || hovered {
            pal.text_primary
        } else {
            pal.text_secondary
        };
        draw_centered_icon_clipped(desktop, rect, icon, sz, fg, clip);
        let dot_color = if idx == 0 {
            Some(pal.success)
        } else if idx == 1 {
            if t.net_online {
                Some(pal.success)
            } else if t.wifi_connected {
                Some(pal.warn)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(dot) = dot_color {
            let r = dp(2, s).max(2);
            let clamped = sz.clamp(MIN_ICON_SIZE_PX, MAX_ICON_SIZE_PX);
            let ix = rect.x + (rect.w.saturating_sub(clamped) / 2) as i32;
            let iy = rect.y + (rect.h.saturating_sub(clamped) / 2) as i32;
            fill_circle(
                &mut desktop.surface,
                ix + clamped as i32 - r as i32 / 2,
                iy + clamped as i32 - r as i32 / 2,
                r,
                dot,
                clip,
            );
        }
    }
}

pub(super) fn draw_clock_pill_clipped(
    desktop: &mut Desktop,
    rect: Rect,
    compact: bool,
    pal: &ShellPalette,
    s: u32,
    clip: Rect,
) {
    let Some(tclip) = rect.intersect(clip) else {
        return;
    };
    let is_open = desktop.tray_popup == Some(TrayPopup::Calendar);
    let is_hov = rect.contains_point(desktop.pointer.x, desktop.pointer.y);
    if is_open || is_hov {
        fill_rounded_rect_clipped(
            &mut desktop.surface,
            rect,
            dp(6, s),
            if is_open {
                pal.accent_subtle
            } else {
                pal.capsule_hover
            },
            clip,
        );
    }
    let (_, tok) = split_status_clock(&desktop.status_text);
    let time = tok.unwrap_or("--:--");
    let label = if compact {
        String::from(time)
    } else {
        format!(
            "{} {}  {}",
            month_short_name(desktop.cal_month),
            desktop.cal_day,
            time
        )
    };
    let px = dp(12, s).min(rect.h.saturating_sub(4).max(8));
    let (tw, _) =
        desktop
            .typography
            .measure_text_weighted(FontFamily::Sans, FontWeight::Medium, px, &label);
    let tx = rect.x + (rect.w.saturating_sub(tw) / 2) as i32;
    let ty = rect.y
        + desktop
            .typography
            .vertical_center_y(FontFamily::Sans, px, 0, rect.h) as i32;
    let fg = if is_open {
        pal.accent
    } else {
        pal.text_primary
    };
    let _ = desktop.typography.draw_text_weighted(
        &mut desktop.surface,
        FontFamily::Sans,
        FontWeight::Medium,
        px,
        tx,
        ty,
        &label,
        fg,
        Some(tclip),
    );
}

const fn tile_accent_color(icon: IconId, pal: &ShellPalette) -> Color {
    match icon {
        IconId::Terminal => Color::rgb(0x10, 0xB9, 0x81),
        IconId::Browser => Color::rgb(0x0E, 0xA5, 0xE9),
        IconId::Files => Color::rgb(0x3B, 0x82, 0xF6),
        IconId::Editor => Color::rgb(0xF5, 0x9E, 0x0B),
        IconId::Store => Color::rgb(0x63, 0x66, 0xF1),
        IconId::Copilot => Color::rgb(0xA8, 0x55, 0xF7),
        IconId::ShieldCheck | IconId::Shield => Color::rgb(0x22, 0xC5, 0x5E),
        IconId::Settings => Color::rgb(0x94, 0xA3, 0xB8),
        IconId::SysMon => Color::rgb(0x38, 0xBD, 0xF8),
        IconId::HwDiag => Color::rgb(0xFB, 0x92, 0x3C),
        IconId::Inspector => Color::rgb(0xEC, 0x48, 0x99),
        IconId::Viewer => Color::rgb(0x14, 0xB8, 0xA6),
        IconId::Installer => Color::rgb(0xF9, 0x73, 0x16),
        IconId::Ssh => Color::rgb(0x84, 0xCC, 0x16),
        _ => pal.accent,
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_tile_clipped(
    desktop: &mut Desktop,
    rect: Rect,
    r: u32,
    icon: IconId,
    hovered: bool,
    running: bool,
    active: bool,
    minimized_only: bool,
    bar: Rect,
    full_tb: bool,
    pal: &ShellPalette,
    s: u32,
    clip: Rect,
) {
    let tile_band = Rect::new(
        rect.x,
        rect.y,
        rect.w,
        (bar.bottom() - rect.y).max(rect.h as i32) as u32,
    );
    if tile_band.intersect(clip).is_none() {
        return;
    }
    let tile_c = tile_accent_color(icon, pal);
    let hc = desktop.a11y.high_contrast;
    let light = pal.is_light();
    let fill = if hc {
        if hovered {
            pal.accent_subtle
        } else if active {
            pal.capsule_hover
        } else {
            pal.capsule_bg
        }
    } else if hovered {
        tile_c.with_alpha(if light { 76 } else { 96 })
    } else if active {
        tile_c.with_alpha(if light { 58 } else { 76 })
    } else if running {
        tile_c.with_alpha(if light { 42 } else { 54 })
    } else {
        tile_c.with_alpha(if light { 28 } else { 36 })
    };
    fill_rounded_rect_clipped(&mut desktop.surface, rect, r, fill, clip);

    if hc {
        let border_c = if hovered || active {
            pal.accent
        } else {
            pal.glass_border
        };
        stroke_rounded_rect(&mut desktop.surface, rect, r, 1, border_c, clip);
    }

    let fg = if hc {
        if active || hovered {
            pal.accent
        } else {
            pal.text_primary
        }
    } else if light {
        if hovered || active {
            tile_c.darken(75)
        } else {
            tile_c.darken(48)
        }
    } else if hovered || active {
        Color::WHITE
    } else {
        tile_c.lerp(Color::WHITE, 168)
    };
    draw_centered_icon_clipped(desktop, rect, icon, (rect.w * 56) / 100, fg, clip);
    if !running {
        return;
    }
    let iy = (rect.bottom() + dp(2, s) as i32).min(bar.bottom() - dp(5, s) as i32);
    if full_tb {
        let (w, h) = (dp(if active { 16 } else { 8 }, s), dp(3, s).max(2));
        let ix = rect.x + (rect.w.saturating_sub(w) / 2) as i32;
        let ind = Rect::new(ix, iy, w, h);
        if active {
            fill_rounded_rect_clipped(&mut desktop.surface, ind, 1, pal.accent, clip);
        } else if minimized_only {
            stroke_rounded_rect(&mut desktop.surface, ind, 1, 1, pal.warn, clip);
        } else {
            fill_rounded_rect_clipped(&mut desktop.surface, ind, 1, pal.text_secondary, clip);
        }
    } else if active {
        let (w, h) = (dp(10, s), dp(3, s).max(2));
        let ix = rect.x + (rect.w.saturating_sub(w) / 2) as i32;
        fill_rounded_rect_clipped(
            &mut desktop.surface,
            Rect::new(ix, iy, w, h),
            1,
            pal.accent,
            clip,
        );
    } else if minimized_only {
        // Distinct hollow amber pill indicator when all window(s) for this app are minimized.
        let (w, h) = (dp(8, s), dp(4, s).max(3));
        let ix = rect.x + (rect.w.saturating_sub(w) / 2) as i32;
        stroke_rounded_rect(
            &mut desktop.surface,
            Rect::new(ix, iy, w, h),
            2,
            1,
            pal.warn,
            clip,
        );
    } else {
        let dr = dp(2, s).max(2);
        fill_circle(
            &mut desktop.surface,
            rect.x + (rect.w / 2) as i32,
            iy + dr as i32 / 2,
            dr,
            pal.accent,
            clip,
        );
    }
}

pub(super) fn draw_app_tiles_clipped(
    desktop: &mut Desktop,
    tiles: &DockTiles,
    bar: Rect,
    full_tb: bool,
    pal: &ShellPalette,
    s: u32,
    clip: Rect,
) {
    if bar.intersect(clip).is_none() {
        return;
    }
    let r = dp(if full_tb { 8 } else { 10 }, s);
    let ws = desktop.active_workspace;
    for (idx, &rect) in tiles.pinned.iter().enumerate() {
        if rect.is_empty() {
            continue;
        }
        let (mut run, mut act, mut any_visible, mut any_minimized) = (false, false, false, false);
        for w in &desktop.windows {
            let allow_flag = (w.flags & WIN_FLAG_FULLSCREEN) == 0
                && (idx == 0 || (w.flags & WIN_FLAG_OVERLAY) == 0);
            if w.workspace == ws && allow_flag && pinned_index_for_window(&w.title) == Some(idx) {
                run = true;
                act |= w.active && w.visible;
                any_visible |= w.visible;
                any_minimized |= !w.visible;
            }
        }
        let minimized_only = run && !act && any_minimized && !any_visible;
        let hov = desktop.hovered_dock_idx == Some(idx);
        draw_tile_clipped(
            desktop,
            rect,
            r,
            DOCK_PINNED_APPS[idx].icon,
            hov,
            run,
            act,
            minimized_only,
            bar,
            full_tb,
            pal,
            s,
            clip,
        );
    }
    if let Some(dx) = tiles.divider_x {
        let py = dp(10, s).min(bar.h / 3);
        if let Some(div_vis) = Rect::new(
            dx,
            bar.y + py as i32,
            dp(1, s),
            bar.h.saturating_sub(py * 2),
        )
        .intersect(clip)
        {
            desktop.surface.fill_rect(div_vis, pal.glass_border);
        }
    }
    for (j, &(wid, rect)) in tiles.unpinned.iter().enumerate() {
        if rect.is_empty() {
            continue;
        }
        let Some((icon, act, minimized_only)) = desktop.window(wid).map(|w| {
            (
                WindowChrome::app_icon_for_title(&w.title),
                w.active && w.visible,
                !w.visible,
            )
        }) else {
            continue;
        };
        let hov = desktop.hovered_dock_idx == Some(DOCK_PINNED_APPS.len() + j);
        draw_tile_clipped(
            desktop,
            rect,
            r,
            icon,
            hov,
            true,
            act,
            minimized_only,
            bar,
            full_tb,
            pal,
            s,
            clip,
        );
    }
}

pub(super) fn render_dock_tooltip_clipped(
    desktop: &mut Desktop,
    layout: &FloatingDockLayout,
    pal: &ShellPalette,
    clip: Rect,
) {
    let Some(idx) = desktop.hovered_dock_idx else {
        return;
    };
    let (tr, label) = if idx < DOCK_PINNED_APPS.len() {
        (
            layout.tiles.pinned[idx],
            String::from(DOCK_PINNED_APPS[idx].label),
        )
    } else {
        let Some(&(wid, r)) = layout.tiles.unpinned.get(idx - DOCK_PINNED_APPS.len()) else {
            return;
        };
        let Some(t) = desktop.window(wid).map(|w| w.title.clone()) else {
            return;
        };
        (r, t)
    };
    if tr.is_empty() || label.is_empty() {
        return;
    }
    let s = desktop.chrome_scale_pct();
    let px = dp(12, s);
    let (tw, th) =
        desktop
            .typography
            .measure_text_weighted(FontFamily::Sans, FontWeight::Medium, px, &label);
    let (pad_x, pad_y) = (dp(10, s), dp(5, s));
    let (pw, ph) = (
        tw.saturating_add(pad_x * 2)
            .min(desktop.width().saturating_sub(8)),
        th.saturating_add(pad_y * 2),
    );
    let max_x = desktop.width().saturating_sub(pw + 4) as i32;
    let rx = (tr.x + (tr.w / 2) as i32 - (pw / 2) as i32).clamp(4, max_x.max(4));
    let ry = layout
        .bar
        .y
        .saturating_sub(ph as i32 + dp(6, s) as i32)
        .max(4);
    let rect = Rect::new(rx, ry, pw, ph);
    if ShadowElevation::Card
        .expand_bounds_scaled(rect, desktop.display_scale())
        .intersect(clip)
        .is_none()
    {
        return;
    }
    draw_glass_surface_clipped(
        desktop,
        rect,
        [dp(8, s); 4],
        Some(ShadowElevation::Card),
        pal,
        clip,
    );
    if let Some(tclip) = rect.intersect(clip) {
        let ty = rect.y
            + desktop
                .typography
                .vertical_center_y(FontFamily::Sans, px, 0, rect.h) as i32;
        let _ = desktop.typography.draw_text_weighted(
            &mut desktop.surface,
            FontFamily::Sans,
            FontWeight::Medium,
            px,
            rect.x + pad_x as i32,
            ty,
            &label,
            pal.text_primary,
            Some(tclip),
        );
    }
}
