// SPDX-License-Identifier: Apache-2.0
//! Desktop v6 Client-Side Decorated (CSD) unified headerbar geometry, hit-testing,
//! and compositing (`WIN_FLAG_UNIFIED_HEADER = 1 << 5`).

#![forbid(unsafe_code)]

use crate::draw::fill_rounded_rect_corners;
use crate::icons::IconAtlas;
use crate::semantic::Role;
use crate::shadow::{ShadowCache, ShadowElevation};
use crate::surface::{Rect, Surface};

use super::chrome::{
    FrameCtx, WindowCornerMode, blit_client_rounded, draw_cached_shadow, draw_frame_rim,
    render_forge_capsules_rects, v5_window_radii,
};
use super::input::hit_test_node;
use super::shell_theme::{WindowControlsSide, dp};
use super::{
    ChromeButton, WIN_FLAG_FRAMELESS, WIN_FLAG_FULLSCREEN, WIN_FLAG_OVERLAY,
    WIN_FLAG_UNIFIED_HEADER, Window, WindowChrome,
};

/// Logical height (`46dp`) of the Client-Side Decorated (CSD) unified headerbar band.
pub const CSD_HEADER_HEIGHT_DP: u32 = 46;

/// Returns `true` when `flags` designates a CSD unified-header window (without frameless,
/// fullscreen, or overlay overrides).
pub const fn is_unified_header(flags: u8) -> bool {
    (flags & WIN_FLAG_UNIFIED_HEADER) != 0
        && (flags & (WIN_FLAG_FRAMELESS | WIN_FLAG_FULLSCREEN | WIN_FLAG_OVERLAY)) == 0
}

/// Computes the top `46dp` CSD unified headerbar strip inside `bounds` at `scale_pct`.
pub const fn csd_header_rect(bounds: Rect, scale_pct: u32) -> Rect {
    let h = dp(CSD_HEADER_HEIGHT_DP, scale_pct);
    Rect::new(
        bounds.x,
        bounds.y,
        bounds.w,
        if bounds.h < h { bounds.h } else { h },
    )
}

/// Computes the full-height client content rectangle for a CSD unified-header window
/// (`1px` inset border when floating/snapped, full outer bounds when maximized).
pub const fn csd_client_rect(bounds: Rect, maximized: bool) -> Rect {
    if maximized {
        bounds
    } else {
        Rect::new(
            bounds.x.saturating_add(1),
            bounds.y.saturating_add(1),
            bounds.w.saturating_sub(2),
            bounds.h.saturating_sub(2),
        )
    }
}

const fn fit_csd_capsule(bar: Rect, x: i32, y: i32, w: u32, h: u32) -> Rect {
    if w == 0 || h == 0 || x < bar.x || (x as i64) + (w as i64) > (bar.x as i64) + (bar.w as i64) {
        Rect::new(0, 0, 0, 0)
    } else {
        Rect::new(x, y, w, h)
    }
}

/// Computes the 3 Forge Capsule button rectangles vertically centered inside the `46dp` CSD
/// headerbar strip, respecting `side` (`Right` or `Left`) and `scale_pct`.
pub const fn csd_button_rects(
    bounds: Rect,
    side: WindowControlsSide,
    scale_pct: u32,
) -> [(ChromeButton, Rect); 3] {
    let bar = csd_header_rect(bounds, scale_pct);
    let bw = dp(WindowChrome::V5_CAPSULE_WIDTH, scale_pct);
    let raw_h = dp(WindowChrome::V5_CAPSULE_HEIGHT, scale_pct);
    let bh = if bar.h < raw_h { bar.h } else { raw_h };
    let step = bw.saturating_add(dp(WindowChrome::V5_CAPSULE_GAP, scale_pct));
    let pad = dp(WindowChrome::V5_CAPSULE_PAD, scale_pct);
    let y = bar.y.saturating_add_unsigned(bar.h.saturating_sub(bh) / 2);
    match side {
        WindowControlsSide::Right => {
            let cx = bar.right().saturating_sub(pad.saturating_add(bw) as i32);
            let mx = cx.saturating_sub(step as i32);
            let nx = mx.saturating_sub(step as i32);
            [
                (ChromeButton::Minimize, fit_csd_capsule(bar, nx, y, bw, bh)),
                (ChromeButton::Maximize, fit_csd_capsule(bar, mx, y, bw, bh)),
                (ChromeButton::Close, fit_csd_capsule(bar, cx, y, bw, bh)),
            ]
        }
        WindowControlsSide::Left => {
            let cx = bar.x.saturating_add_unsigned(pad);
            let nx = cx.saturating_add_unsigned(step);
            let mx = nx.saturating_add_unsigned(step);
            [
                (ChromeButton::Close, fit_csd_capsule(bar, cx, y, bw, bh)),
                (ChromeButton::Minimize, fit_csd_capsule(bar, nx, y, bw, bh)),
                (ChromeButton::Maximize, fit_csd_capsule(bar, mx, y, bw, bh)),
            ]
        }
    }
}

/// Hit-tests `(px, py)` against the 3 Forge Capsules inside a CSD window's `46dp` headerbar.
pub const fn csd_hit_button(
    bounds: Rect,
    px: i32,
    py: i32,
    side: WindowControlsSide,
    scale_pct: u32,
) -> Option<ChromeButton> {
    let btns = csd_button_rects(bounds, side, scale_pct);
    let mut i = 0;
    while i < 3 {
        if btns[i].1.contains_point(px, py) {
            return Some(btns[i].0);
        }
        i += 1;
    }
    None
}

/// Returns the active header/titlebar strip rectangle for either a CSD (`46dp`) or classic (`34dp`) window.
pub const fn window_header_rect(bounds: Rect, flags: u8, scale_pct: u32) -> Rect {
    if is_unified_header(flags) {
        csd_header_rect(bounds, scale_pct)
    } else {
        WindowChrome::v5_title_bar_rect(bounds, scale_pct)
    }
}

/// Returns the 3 Forge Capsule rectangles for either a CSD or classic decorated window.
pub const fn window_button_rects(
    bounds: Rect,
    flags: u8,
    side: WindowControlsSide,
    scale_pct: u32,
) -> [(ChromeButton, Rect); 3] {
    if is_unified_header(flags) {
        csd_button_rects(bounds, side, scale_pct)
    } else {
        WindowChrome::v5_button_rects(bounds, side, scale_pct)
    }
}

/// Hit-tests `(px, py)` against the 3 Forge Capsules for either a CSD or classic decorated window.
pub const fn window_hit_button(
    bounds: Rect,
    flags: u8,
    px: i32,
    py: i32,
    side: WindowControlsSide,
    scale_pct: u32,
) -> Option<ChromeButton> {
    if is_unified_header(flags) {
        csd_hit_button(bounds, px, py, side, scale_pct)
    } else {
        WindowChrome::v5_hit_button(bounds, px, py, side, scale_pct)
    }
}

/// Returns `true` if `(px, py)` lands on an interactive client [`crate::SemanticNode`] inside `win`
/// (e.g., a CSD headerbar button, tab, search input, or clickable control) rather than empty
/// drag/double-click/menu chrome space.
pub(super) fn csd_hits_interactive_node(win: &Window, client_rect: Rect, px: i32, py: i32) -> bool {
    if !client_rect.contains_point(px, py) {
        return false;
    }
    let cx = px.saturating_sub(client_rect.x);
    let cy = py.saturating_sub(client_rect.y);
    let Some(nid) = hit_test_node(&win.tree, cx, cy) else {
        return false;
    };
    if nid == win.tree.root {
        return false;
    }
    let Some(node) = win.tree.get(nid) else {
        return false;
    };
    if node.is_disabled() {
        return false;
    }
    !node.actions.is_empty()
        || node.is_focusable()
        || matches!(
            node.role,
            Role::Button | Role::TextInput | Role::Link | Role::ListItem | Role::Form
        )
}

/// Renders a Client-Side Decorated (`WIN_FLAG_UNIFIED_HEADER`) window frame: floating dual drop
/// shadow, theme-matched window background (preventing black resize deltas), rounded full-height
/// client surface blit, Forge Capsules overlay, and hairline rim.
pub(super) fn render_csd_window(
    surface: &mut Surface,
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

    let is_max = ctx.corner_mode == WindowCornerMode::Maximized;
    let client_rect = csd_client_rect(b, is_max);
    let client_covers = ctx.client_opaque
        && !ctx.scale_client
        && !client_rect.is_empty()
        && ctx
            .win
            .client_surface
            .as_ref()
            .is_some_and(|c| c.width() >= client_rect.w && c.height() >= client_rect.h);
    if client_covers {
        // Skip redundant full-window background fill whenever an opaque client covers the entire
        // interior; only paint the thin corner/border strips outside the opaque interior rows so
        // rounded-corner anti-aliasing and 1px frame edges stay bit-identical.
        if !is_max {
            let top_r = radii[0].max(radii[1]).max(1);
            let bot_r = radii[2].max(radii[3]).max(1);
            let top_h = top_r.min(b.h);
            if let Some(top_clip) = Rect::new(b.x, b.y, b.w, top_h).intersect(ctx.clip) {
                fill_rounded_rect_corners(surface, b, radii, ctx.palette.window_bg, top_clip);
            }
            let mid_y = b.y.saturating_add_unsigned(top_h);
            let mid_h = b.h.saturating_sub(top_h).saturating_sub(bot_r);
            if mid_h > 0 {
                if let Some(left_edge) = Rect::new(b.x, mid_y, 1, mid_h).intersect(ctx.clip) {
                    surface.fill_rect(left_edge, ctx.palette.window_bg);
                }
                if b.w >= 2
                    && let Some(right_edge) =
                        Rect::new(b.right() - 1, mid_y, 1, mid_h).intersect(ctx.clip)
                {
                    surface.fill_rect(right_edge, ctx.palette.window_bg);
                }
            }
            let bot_y = mid_y.saturating_add_unsigned(mid_h);
            let bot_h = b.bottom().saturating_sub(bot_y).max(0) as u32;
            if bot_h > 0
                && let Some(bot_clip) = Rect::new(b.x, bot_y, b.w, bot_h).intersect(ctx.clip)
            {
                fill_rounded_rect_corners(surface, b, radii, ctx.palette.window_bg, bot_clip);
            }
        }
    } else {
        // Fill rounded window interior with `palette.window_bg` whenever the client surface is
        // missing, translucent, scaled, or smaller than `client_rect` (e.g. live resize delta).
        fill_rounded_rect_corners(surface, b, radii, ctx.palette.window_bg, ctx.clip);
    }

    if !client_rect.is_empty()
        && let Some(ref client) = ctx.win.client_surface
    {
        let inner_radii = if is_max {
            [0; 4]
        } else {
            radii.map(|r| r.saturating_sub(1))
        };
        blit_client_rounded(
            surface,
            client,
            client_rect,
            inner_radii,
            ctx.client_opaque,
            ctx.scale_client,
            ctx.clip,
        );
    }

    overlay_csd_capsules_and_rim(surface, icons, ctx, radii);
}

/// Overlays CSD Forge Capsules and non-maximized specular/hairline rim on top of the client surface.
pub(super) fn overlay_csd_capsules_and_rim(
    surface: &mut Surface,
    icons: &mut IconAtlas,
    ctx: &FrameCtx<'_>,
    radii: [u32; 4],
) {
    let btns = csd_button_rects(ctx.win.bounds, ctx.side, ctx.scale_pct);
    render_forge_capsules_rects(surface, icons, ctx, btns);
    if ctx.corner_mode != WindowCornerMode::Maximized {
        draw_frame_rim(surface, radii, ctx);
    }
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec};

    use super::*;
    use crate::color::Color;
    use crate::compositor::{Desktop, ThemeMode};
    use crate::semantic::{SemanticNode, SemanticTree};

    #[test]
    fn csd_geometry_capsules_and_interactive_hit_testing() {
        let bounds = Rect::new(100, 80, 600, 420);
        assert!(is_unified_header(WIN_FLAG_UNIFIED_HEADER));
        assert!(!is_unified_header(0));
        assert!(!is_unified_header(
            WIN_FLAG_UNIFIED_HEADER | WIN_FLAG_FRAMELESS
        ));

        let client = csd_client_rect(bounds, false);
        assert_eq!(client, Rect::new(101, 81, 598, 418));
        assert_eq!(csd_client_rect(bounds, true), bounds);

        let hdr = csd_header_rect(bounds, 100);
        assert_eq!(hdr, Rect::new(100, 80, 600, 46));

        let right_btns = csd_button_rects(bounds, WindowControlsSide::Right, 100);
        let close_r = right_btns[2].1;
        assert_eq!(right_btns[2].0, ChromeButton::Close);
        assert_eq!(close_r.y, 80 + (46 - 22) / 2);
        assert_eq!(
            csd_hit_button(
                bounds,
                close_r.x + 4,
                close_r.y + 4,
                WindowControlsSide::Right,
                100
            ),
            Some(ChromeButton::Close)
        );

        let left_btns = csd_button_rects(bounds, WindowControlsSide::Left, 100);
        assert_eq!(left_btns[0].0, ChromeButton::Close);
        assert!(left_btns[0].1.x < left_btns[2].1.x);

        let mut desktop = Desktop::new(1280, 800);
        let wid = desktop
            .open_window_with_flags(
                7,
                String::from("Files"),
                100,
                80,
                600,
                420,
                WIN_FLAG_UNIFIED_HEADER,
            )
            .unwrap();
        let mut root = SemanticNode::new(0, Role::Window, "Files", Rect::new(0, 0, 598, 418));
        root.children = vec![1, 2];
        let header_bg = SemanticNode::new(1, Role::Container, "Header", Rect::new(0, 0, 598, 46));
        let mut back_btn = SemanticNode::new(2, Role::Button, "Back", Rect::new(12, 8, 32, 30));
        back_btn.actions = vec![String::from("click")];
        desktop
            .set_window_tree(
                wid,
                SemanticTree {
                    root: 0,
                    nodes: vec![root, header_bg, back_btn],
                },
            )
            .unwrap();

        let win = desktop.window(wid).unwrap();
        let c = desktop.window_client_rect(win);
        assert_eq!(c, Rect::new(101, 81, 598, 418));
        // Clicking the Back button hits an interactive node (does not drag).
        assert!(csd_hits_interactive_node(win, c, c.x + 20, c.y + 20));
        // Clicking empty toolbar space in top 46dp does NOT hit an interactive node (drags!).
        assert!(!csd_hits_interactive_node(win, c, c.x + 220, c.y + 20));
    }

    #[test]
    fn resize_larger_fills_newly_exposed_delta_with_theme_window_bg() {
        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            let mut desktop = Desktop::new(1024, 768);
            desktop.set_theme(mode);
            let expected_bg = desktop.shell_palette().window_bg;

            for flags in [0u8, WIN_FLAG_UNIFIED_HEADER] {
                let wid = desktop
                    .open_window_with_flags(1, String::from("Editor"), 80, 80, 300, 220, flags)
                    .unwrap();
                let c0 = desktop.window_client_rect(desktop.window(wid).unwrap());
                let fill = Color::rgb(0x33, 0x66, 0xAA);
                desktop
                    .set_window_surface(wid, Surface::new(c0.w, c0.h, fill))
                    .unwrap();
                let _ = desktop.render();

                // Grow window larger than its existing client_surface without submitting a new scene.
                desktop.resize_window(wid, 460, 340).unwrap();
                let c1 = desktop.window_client_rect(desktop.window(wid).unwrap());
                let (surf, _) = desktop.render();

                // Newly exposed right strip & bottom strip must be `pal.window_bg` (not black!).
                let right_px = surf.get_pixel(c1.x + c0.w as i32 + 20, c1.y + 80);
                let bottom_px = surf.get_pixel(c1.x + 40, c1.y + c0.h as i32 + 20);
                assert_eq!(right_px, Some(expected_bg));
                assert_eq!(bottom_px, Some(expected_bg));
                assert_ne!(right_px, Some(Color::BLACK));
                desktop.close_window(wid).unwrap();
            }
        }
    }
}
