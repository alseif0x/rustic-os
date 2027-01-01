// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 Desktop Shell bars (`M91`): Adaptive Frosted Glass Top Bar,
//! Floating Glass Dock with Intelligent Dodge, and 1-click Full Taskbar (`44dp`).

use alloc::string::String;
use alloc::vec::Vec;

use crate::glyph_atlas::{FontFamily, FontWeight};
use crate::icons::IconId;
use crate::semantic::WindowId;
use crate::shadow::ShadowElevation;
use crate::surface::Rect;

use super::shell_bar_draw::{
    draw_app_tiles_clipped, draw_centered_icon_clipped, draw_clock_pill_clipped,
    draw_glass_surface_clipped, draw_tiling_pill_clipped, draw_tray_icons_clipped,
    draw_ws_dots_clipped, render_dock_tooltip_clipped,
};
use super::shell_theme::{ShellLayoutMode, TopBarMode, dp};
use super::{
    Desktop, WIN_FLAG_FULLSCREEN, WIN_FLAG_OVERLAY, WORKSPACE_COUNT, Window, WindowChrome,
};

pub const TOP_BAR_HEIGHT_DP: u32 = 32;
pub const TOP_BAR_FLOAT_MARGIN_DP: u32 = 6;
pub const TOP_BAR_FLOAT_RADIUS_DP: u32 = 12;
pub const TOP_BAR_DOCK_SNAP_MARGIN_DP: u32 = 2;
pub const DOCK_HEIGHT_DP: u32 = 56;
pub const DOCK_RADIUS_DP: u32 = 16;
pub const DOCK_BOTTOM_MARGIN_DP: u32 = 8;
pub const DOCK_TILE_DP: u32 = 40;
pub const FULL_TASKBAR_HEIGHT_DP: u32 = 44;
pub const DOCK_EDGE_REVEAL_PX: i32 = 12;

/// Returns the bottom-edge pointer reveal band height (`12dp`, i.e. `24px` at `2x` HiDPI)
/// used to wake an auto-dodged Floating Dock.
pub const fn dock_edge_reveal_band_px(scale_pct: u32) -> u32 {
    dp(DOCK_EDGE_REVEAL_PX as u32, scale_pct)
}

pub(super) const TRAY_COUNT: usize = 6;

/// Pinned Aurora Forge v5 Dock / Taskbar application descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DockPinnedApp {
    pub id: &'static str,
    pub label: &'static str,
    pub icon: IconId,
}

const fn app(id: &'static str, label: &'static str, icon: IconId) -> DockPinnedApp {
    DockPinnedApp { id, label, icon }
}

/// Pinned Aurora Forge v5 Dock applications (9 with `ai-ui`, 8 in Clean Edition).
#[cfg(feature = "ai-ui")]
pub const DOCK_PINNED_APPS: [DockPinnedApp; 9] = [
    app("launcher", "Apps", IconId::SnapGrid),
    app("terminal", "Terminal", IconId::Terminal),
    app("browser", "Browser", IconId::Browser),
    app("files", "Files", IconId::Files),
    app("notes", "Editor", IconId::Editor),
    app("store", "Store", IconId::Store),
    app("ai", "Copilot", IconId::Copilot),
    app("guard", "Shield", IconId::ShieldCheck),
    app("settings", "Settings", IconId::Settings),
];

/// Pinned Aurora Forge v5 Dock applications (Clean Edition without Copilot).
#[cfg(not(feature = "ai-ui"))]
pub const DOCK_PINNED_APPS: [DockPinnedApp; 8] = [
    app("launcher", "Apps", IconId::SnapGrid),
    app("terminal", "Terminal", IconId::Terminal),
    app("browser", "Browser", IconId::Browser),
    app("files", "Files", IconId::Files),
    app("notes", "Editor", IconId::Editor),
    app("store", "Store", IconId::Store),
    app("guard", "Shield", IconId::ShieldCheck),
    app("settings", "Settings", IconId::Settings),
];

pub(super) fn has_active_fullscreen(desktop: &Desktop) -> bool {
    desktop.windows.iter().any(|w| {
        w.visible && w.workspace == desktop.active_workspace && (w.flags & WIN_FLAG_FULLSCREEN) != 0
    })
}

pub(super) fn is_window_maximized(desktop: &Desktop, win: &Window) -> bool {
    if !win.visible
        || win.workspace != desktop.active_workspace
        || (win.flags & (WIN_FLAG_OVERLAY | WIN_FLAG_FULLSCREEN)) != 0
    {
        return false;
    }
    let work = work_area(desktop);
    win.bounds.x <= work.x
        && win.bounds.w >= work.w
        && win.bounds.y <= work.y + 1
        && win.bounds.h >= work.h.saturating_sub(2)
}

/// Returns `true` when the Top Bar is hidden (`FullTaskbar` mode or active fullscreen window).
pub fn top_bar_is_hidden(desktop: &Desktop) -> bool {
    desktop.shell_config.layout_mode == ShellLayoutMode::FullTaskbar
        || has_active_fullscreen(desktop)
}

/// Returns `true` when the Top Bar renders flush-docked (`0px` margin/radius, full width).
pub fn top_bar_is_docked(desktop: &Desktop) -> bool {
    match desktop.shell_config.top_bar_mode {
        TopBarMode::AlwaysDocked => true,
        TopBarMode::AlwaysFloating => false,
        TopBarMode::Adaptive => {
            let s = desktop.chrome_scale_pct();
            let thresh = (dp(TOP_BAR_HEIGHT_DP, s) + dp(TOP_BAR_DOCK_SNAP_MARGIN_DP, s)) as i32;
            desktop.windows.iter().any(|w| {
                w.visible
                    && w.workspace == desktop.active_workspace
                    && (w.flags & (WIN_FLAG_OVERLAY | WIN_FLAG_FULLSCREEN)) == 0
                    && (is_window_maximized(desktop, w) || w.bounds.y <= thresh)
            })
        }
    }
}

/// Returns the outer bounding rectangle of the Top Bar, or `None` when hidden.
pub fn top_bar_rect(desktop: &Desktop) -> Option<Rect> {
    if top_bar_is_hidden(desktop) || desktop.width() == 0 || desktop.height() == 0 {
        return None;
    }
    let s = desktop.chrome_scale_pct();
    let h = dp(TOP_BAR_HEIGHT_DP, s).min(desktop.height());
    if h == 0 {
        return None;
    }
    if top_bar_is_docked(desktop) {
        return Some(Rect::new(0, 0, desktop.width(), h));
    }
    let m = dp(TOP_BAR_FLOAT_MARGIN_DP, s);
    if desktop.width() <= m * 2 {
        Some(Rect::new(0, 0, desktop.width(), h))
    } else {
        Some(Rect::new(m as i32, m as i32, desktop.width() - m * 2, h))
    }
}

pub(super) fn dock_nominal_top_y(desktop: &Desktop) -> i32 {
    let s = desktop.chrome_scale_pct();
    match desktop.shell_config.layout_mode {
        ShellLayoutMode::FloatingDock => {
            let h = dp(DOCK_HEIGHT_DP, s).min(desktop.height());
            desktop
                .height()
                .saturating_sub(h.saturating_add(dp(DOCK_BOTTOM_MARGIN_DP, s))) as i32
        }
        ShellLayoutMode::FullTaskbar => {
            let h = dp(FULL_TASKBAR_HEIGHT_DP, s).min(desktop.height());
            desktop.height().saturating_sub(h) as i32
        }
    }
}

/// Returns the nominal centered Floating Dock rectangle (ignoring hide/dodge state).
fn floating_dock_nominal_rect(desktop: &Desktop) -> Option<Rect> {
    if desktop.shell_config.layout_mode != ShellLayoutMode::FloatingDock
        || desktop.width() == 0
        || desktop.height() == 0
    {
        return None;
    }
    let s = desktop.chrome_scale_pct();
    let h = dp(DOCK_HEIGHT_DP, s).min(desktop.height());
    let y = desktop
        .height()
        .saturating_sub(h.saturating_add(dp(DOCK_BOTTOM_MARGIN_DP, s))) as i32;
    let mx = dp(8, s);
    let max_w = desktop.width().saturating_sub(mx * 2).max(1);
    let unp = unpinned_workspace_windows(desktop);
    let (dt, dg, dp_x) = (dp(DOCK_TILE_DP, s), dp(6, s), dp(10, s));
    let bar_w = layout_tile_strip(&unp, mx as i32, max_w, y, h, dt, dg, dp_x, s)
        .content_w
        .min(max_w);
    Some(Rect::new(
        (desktop.width().saturating_sub(bar_w) / 2) as i32,
        y,
        bar_w,
        h,
    ))
}

/// Returns `true` when the Floating Dock (or Full Taskbar on fullscreen) is hidden.
///
/// In `FloatingDock` mode, Intelligent 2D Dodge hides the Dock ONLY when a fullscreen window is
/// active, a visible window on the active workspace is maximized, or a visible non-overlay window
/// actually intersects in 2D with the nominal centered Floating Dock footprint.
pub fn dock_is_hidden(desktop: &Desktop) -> bool {
    if has_active_fullscreen(desktop) {
        return true;
    }
    if desktop.shell_config.layout_mode == ShellLayoutMode::FullTaskbar || desktop.dock_edge_reveal
    {
        return false;
    }
    let Some(nominal) = floating_dock_nominal_rect(desktop) else {
        return false;
    };
    let dodge_zone = Rect::new(
        nominal.x,
        nominal.y,
        nominal.w,
        (desktop.height() as i32 - nominal.y).max(0) as u32,
    );
    desktop.windows.iter().any(|w| {
        w.visible
            && w.workspace == desktop.active_workspace
            && (w.flags & (WIN_FLAG_OVERLAY | WIN_FLAG_FULLSCREEN)) == 0
            && (is_window_maximized(desktop, w) || w.bounds.intersect(dodge_zone).is_some())
    })
}

/// Returns the active Desktop work area available for snapping, maximizing, and tiling windows.
pub fn work_area(desktop: &Desktop) -> Rect {
    let s = desktop.chrome_scale_pct();
    let (w, h) = (desktop.width(), desktop.height());
    match desktop.shell_config.layout_mode {
        ShellLayoutMode::FloatingDock => {
            let y = if top_bar_is_hidden(desktop) {
                0
            } else {
                dp(TOP_BAR_HEIGHT_DP, s).min(h)
            };
            Rect::new(0, y as i32, w, h.saturating_sub(y))
        }
        ShellLayoutMode::FullTaskbar => {
            let bh = if has_active_fullscreen(desktop) {
                0
            } else {
                dp(FULL_TASKBAR_HEIGHT_DP, s).min(h)
            };
            Rect::new(0, 0, w, h.saturating_sub(bh))
        }
    }
}

pub(super) fn pinned_index_for_window(title: &str) -> Option<usize> {
    let icon = match WindowChrome::app_icon_for_title(title) {
        IconId::Shield => IconId::ShieldCheck,
        IconId::Search => IconId::SnapGrid,
        other => other,
    };
    DOCK_PINNED_APPS.iter().position(|a| a.icon == icon)
}

pub(super) fn dock_launcher_id_to_index(id: &str) -> Option<usize> {
    let canonical = match id {
        "launcher" | "apps" | "spotlight" => "launcher",
        "terminal" => "terminal",
        "browser" => "browser",
        "files" => "files",
        "notes" | "editor" => "notes",
        "store" => "store",
        #[cfg(feature = "ai-ui")]
        "ai" | "copilot" => "ai",
        "guard" | "shield" | "approvals" | "agents" => "guard",
        "settings" => "settings",
        _ => return None,
    };
    DOCK_PINNED_APPS.iter().position(|a| a.id == canonical)
}

pub(super) fn dock_pinned_id(idx: usize) -> &'static str {
    DOCK_PINNED_APPS.get(idx).map_or("terminal", |a| a.id)
}

fn unpinned_workspace_windows(desktop: &Desktop) -> Vec<WindowId> {
    let mut ids: Vec<WindowId> = desktop
        .windows
        .iter()
        .filter(|w| {
            w.workspace == desktop.active_workspace
                && (w.flags & (WIN_FLAG_OVERLAY | WIN_FLAG_FULLSCREEN)) == 0
                && pinned_index_for_window(&w.title).is_none()
        })
        .map(|w| w.id)
        .collect();
    ids.sort_unstable();
    ids
}

fn active_app_title(desktop: &Desktop) -> &str {
    desktop
        .active_window_id()
        .and_then(|id| desktop.window(id))
        .map(|w| w.title.as_str())
        .filter(|t| !t.is_empty())
        .unwrap_or("RusticOS")
}

struct TopBarLayout {
    bar: Rect,
    docked: bool,
    overview: Rect,
    title_rect: Rect,
    ws_dots: [Rect; 4],
    tiling_pill: Rect,
    clock: Rect,
    tray: [Rect; TRAY_COUNT],
    compact_clock: bool,
}

fn compute_ws_dots(
    start_x: i32,
    bar_y: i32,
    bar_h: u32,
    active_ws: u8,
    s: u32,
) -> ([Rect; 4], i32) {
    let (aw, iw, gap) = (dp(18, s), dp(10, s), dp(4, s) as i32);
    let pad_y = dp(4, s).min(bar_h / 4);
    let (hit_y, hit_h) = (bar_y + pad_y as i32, bar_h.saturating_sub(pad_y * 2).max(1));
    let mut dots = [Rect::default(); 4];
    let mut x = start_x;
    for (ws, slot) in dots.iter_mut().enumerate() {
        let w = if ws as u8 == active_ws { aw } else { iw };
        *slot = Rect::new(x, hit_y, w, hit_h);
        x += w as i32 + gap;
    }
    (dots, x - gap)
}

fn tray_slot_widths(desktop: &Desktop, s: u32) -> [u32; TRAY_COUNT] {
    let w = dp(24, s);
    let bat_w = if desktop.power_status.is_some_and(|p| p.battery_present) {
        dp(56, s)
    } else {
        dp(28, s)
    };
    [w, w, w, bat_w, w, w]
}

fn compute_top_bar_layout(desktop: &Desktop) -> Option<TopBarLayout> {
    let bar = top_bar_rect(desktop)?;
    let s = desktop.chrome_scale_pct();
    let (pad_x, gap, tgap) = (dp(10, s) as i32, dp(6, s) as i32, dp(4, s) as i32);
    let slot_ws = tray_slot_widths(desktop, s);
    let ih = dp(24, s).min(bar.h.saturating_sub(4).max(1));
    let iy = bar.y + (bar.h.saturating_sub(ih) / 2) as i32;

    let mut tray = [Rect::default(); TRAY_COUNT];
    let mut rx = bar.right() - pad_x;
    for i in (0..TRAY_COUNT).rev() {
        rx -= slot_ws[i] as i32;
        tray[i] = Rect::new(rx, iy, slot_ws[i], ih);
        if i > 0 {
            rx -= tgap;
        }
    }
    let right_lim = tray[0].x - gap;
    let compact_clock = bar.w < dp(760, s);
    let ov_h = dp(24, s).min(bar.h.saturating_sub(4).max(1));
    let ov_w = if bar.w >= dp(860, s) { dp(62, s) } else { ov_h };
    let overview = Rect::new(
        bar.x + pad_x,
        bar.y + (bar.h.saturating_sub(ov_h) / 2) as i32,
        ov_w,
        ov_h,
    );
    let ws_w = dp(18, s) + dp(10, s) * 3 + dp(4, s) * 3;
    let tiling_on = desktop.workspace_tiling_enabled();
    let tiling_w = if tiling_on { dp(58, s) } else { 0 };
    let tiling_extra = if tiling_on { tiling_w as i32 + gap } else { 0 };
    let min_left = overview.right() + gap + ws_w as i32 + tiling_extra + gap;
    let clk_w =
        dp(if compact_clock { 64 } else { 118 }, s).min((right_lim - min_left).max(0) as u32);
    let clk_x = (bar.x + (bar.w.saturating_sub(clk_w) / 2) as i32)
        .max(min_left)
        .min(right_lim.saturating_sub(clk_w as i32));
    let clock = if clk_w >= dp(28, s) {
        Rect::new(clk_x, iy, clk_w, ih)
    } else {
        Rect::default()
    };

    let left_lim = if clock.is_empty() {
        right_lim
    } else {
        clock.x - gap
    };
    let title_x = overview.right() + gap;
    let max_tw = (left_lim - title_x - ws_w as i32 - tiling_extra - gap * 2).max(0) as u32;
    let font_px = dp(13, s).min(bar.h.saturating_sub(6).max(8));
    let (mw, _) = desktop.typography.measure_text_weighted(
        FontFamily::Sans,
        FontWeight::Bold,
        font_px,
        active_app_title(desktop),
    );
    let title_w = mw.saturating_add(dp(6, s)).min(max_tw);
    let title_rect = Rect::new(title_x, bar.y, title_w, bar.h);
    let ws_x = if title_w > 0 {
        title_rect.right() + gap + dp(4, s) as i32
    } else {
        title_x
    };
    let (ws_dots, ws_end) = compute_ws_dots(ws_x, bar.y, bar.h, desktop.active_workspace, s);
    let tiling_pill = if tiling_on {
        let tx = ws_end + gap;
        let avail = (left_lim - tx).max(0) as u32;
        let pw = tiling_w.min(avail);
        let ph = dp(20, s).min(bar.h.saturating_sub(4).max(1));
        if pw >= dp(24, s) {
            Rect::new(tx, bar.y + (bar.h.saturating_sub(ph) / 2) as i32, pw, ph)
        } else {
            Rect::default()
        }
    } else {
        Rect::default()
    };
    Some(TopBarLayout {
        bar,
        docked: top_bar_is_docked(desktop),
        overview,
        title_rect,
        ws_dots,
        tiling_pill,
        clock,
        tray,
        compact_clock,
    })
}

pub(super) struct DockTiles {
    pub(super) pinned: [Rect; DOCK_PINNED_APPS.len()],
    pub(super) divider_x: Option<i32>,
    pub(super) unpinned: Vec<(WindowId, Rect)>,
    pub(super) content_w: u32,
}

#[allow(clippy::too_many_arguments)]
fn layout_tile_strip(
    unp_ids: &[WindowId],
    band_x: i32,
    band_w: u32,
    bar_y: i32,
    bar_h: u32,
    des_tile: u32,
    des_gap: u32,
    pad_x: u32,
    s: u32,
) -> DockTiles {
    let n_pin = DOCK_PINNED_APPS.len();
    let mut n_unp = unp_ids.len();
    let mut tile = des_tile.min(bar_h.saturating_sub(dp(10, s)).max(16));
    let (mut gap, mut px, sep_w) = (des_gap, pad_x, dp(9, s));
    let calc_w = |t: u32, g: u32, p: u32, u: usize| -> u32 {
        let gaps = (n_pin - 1) + u.saturating_sub(1);
        p * 2 + ((n_pin + u) as u32) * t + (gaps as u32) * g + if u > 0 { sep_w } else { 0 }
    };
    if calc_w(tile, gap, px, n_unp) > band_w {
        gap = gap.min(dp(3, s));
        px = px.min(dp(4, s));
        while n_unp > 0 && calc_w(16, gap, px, n_unp) > band_w {
            n_unp -= 1;
        }
        let gaps = (n_pin - 1) + n_unp.saturating_sub(1);
        let fixed = px * 2 + (gaps as u32) * gap + if n_unp > 0 { sep_w } else { 0 };
        tile = (band_w.saturating_sub(fixed) / (n_pin + n_unp) as u32).clamp(14, tile);
    }
    let content_w = calc_w(tile, gap, px, n_unp).min(band_w);
    let mut x = band_x + (band_w.saturating_sub(content_w) / 2) as i32 + px as i32;
    let ty = bar_y + (bar_h.saturating_sub(tile) / 2) as i32 - dp(1, s) as i32;
    let mut pinned = [Rect::default(); DOCK_PINNED_APPS.len()];
    for (i, slot) in pinned.iter_mut().enumerate() {
        *slot = Rect::new(x, ty, tile, tile);
        x += tile as i32 + if i + 1 < n_pin { gap as i32 } else { 0 };
    }
    let (mut div, mut unpinned) = (None, Vec::with_capacity(n_unp));
    if n_unp > 0 {
        div = Some(x + (sep_w / 2) as i32);
        x += sep_w as i32;
        for (i, &wid) in unp_ids[..n_unp].iter().enumerate() {
            unpinned.push((wid, Rect::new(x, ty, tile, tile)));
            x += tile as i32 + if i + 1 < n_unp { gap as i32 } else { 0 };
        }
    }
    DockTiles {
        pinned,
        divider_x: div,
        unpinned,
        content_w,
    }
}

pub(super) struct FloatingDockLayout {
    pub(super) bar: Rect,
    pub(super) tiles: DockTiles,
}

fn compute_floating_dock_layout(desktop: &Desktop) -> Option<FloatingDockLayout> {
    if desktop.shell_config.layout_mode != ShellLayoutMode::FloatingDock
        || dock_is_hidden(desktop)
        || desktop.width() == 0
        || desktop.height() == 0
    {
        return None;
    }
    let s = desktop.chrome_scale_pct();
    let h = dp(DOCK_HEIGHT_DP, s).min(desktop.height());
    let y = desktop
        .height()
        .saturating_sub(h.saturating_add(dp(DOCK_BOTTOM_MARGIN_DP, s))) as i32;
    let mx = dp(8, s);
    let max_w = desktop.width().saturating_sub(mx * 2).max(1);
    let unp = unpinned_workspace_windows(desktop);
    let (dt, dg, dp_x) = (dp(DOCK_TILE_DP, s), dp(6, s), dp(10, s));
    let bar_w = layout_tile_strip(&unp, mx as i32, max_w, y, h, dt, dg, dp_x, s)
        .content_w
        .min(max_w);
    let bar = Rect::new(
        (desktop.width().saturating_sub(bar_w) / 2) as i32,
        y,
        bar_w,
        h,
    );
    let tiles = layout_tile_strip(&unp, bar.x, bar.w, bar.y, bar.h, dt, dg, dp_x, s);
    Some(FloatingDockLayout { bar, tiles })
}

struct FullTaskbarLayout {
    bar: Rect,
    overview: Rect,
    search: Rect,
    ws_dots: [Rect; 4],
    tiles: DockTiles,
    tray: [Rect; TRAY_COUNT],
    clock: Rect,
}

fn compute_full_taskbar_layout(desktop: &Desktop) -> Option<FullTaskbarLayout> {
    if desktop.shell_config.layout_mode != ShellLayoutMode::FullTaskbar
        || has_active_fullscreen(desktop)
        || desktop.width() == 0
        || desktop.height() == 0
    {
        return None;
    }
    let s = desktop.chrome_scale_pct();
    let h = dp(FULL_TASKBAR_HEIGHT_DP, s).min(desktop.height());
    let bar = Rect::new(0, (desktop.height() - h) as i32, desktop.width(), h);
    let (pad_x, gap, tgap) = (dp(10, s) as i32, dp(6, s) as i32, dp(3, s) as i32);
    let bs = dp(28, s).min(h.saturating_sub(8).max(1));
    let by = bar.y + (h.saturating_sub(bs) / 2) as i32;
    let overview = Rect::new(bar.x + pad_x, by, bs, bs);
    let search = Rect::new(overview.right() + gap, by, bs, bs);
    let (ws_dots, left_end) = compute_ws_dots(
        search.right() + gap + dp(2, s) as i32,
        bar.y,
        h,
        desktop.active_workspace,
        s,
    );

    let slot_ws = tray_slot_widths(desktop, s);
    let ih = dp(26, s).min(h.saturating_sub(6).max(1));
    let iy = bar.y + (h.saturating_sub(ih) / 2) as i32;
    let mut tray = [Rect::default(); TRAY_COUNT];
    let mut rx = bar.right() - pad_x - slot_ws[5] as i32;
    tray[5] = Rect::new(rx, iy, slot_ws[5], ih);
    let clk_w = dp(54, s);
    rx -= tgap + clk_w as i32;
    let clock = Rect::new(rx, iy, clk_w, ih);
    rx -= gap;
    for i in (0..5).rev() {
        rx -= slot_ws[i] as i32;
        tray[i] = Rect::new(rx, iy, slot_ws[i], ih);
        if i > 0 {
            rx -= tgap;
        }
    }

    let cx = left_end + gap;
    let cw = (tray[0].x - gap - cx).max(0) as u32;
    let unp = unpinned_workspace_windows(desktop);
    let tiles = layout_tile_strip(&unp, cx, cw, bar.y, bar.h, dp(32, s), dp(5, s), dp(4, s), s);
    Some(FullTaskbarLayout {
        bar,
        overview,
        search,
        ws_dots,
        tiles,
        tray,
        clock,
    })
}

/// Returns the bounding rectangle of the Floating Dock or Full Taskbar, or `None` when hidden.
pub fn dock_rect(desktop: &Desktop) -> Option<Rect> {
    match desktop.shell_config.layout_mode {
        ShellLayoutMode::FloatingDock => compute_floating_dock_layout(desktop).map(|l| l.bar),
        ShellLayoutMode::FullTaskbar => compute_full_taskbar_layout(desktop).map(|l| l.bar),
    }
}

pub(super) fn hit_shell_bar_hover_item(desktop: &Desktop, px: i32, py: i32) -> Option<u8> {
    match desktop.shell_config.layout_mode {
        ShellLayoutMode::FloatingDock => {
            let layout = compute_top_bar_layout(desktop)?;
            if !layout.bar.contains_point(px, py) {
                return None;
            }
            if layout.overview.contains_point(px, py) {
                return Some(1);
            }
            for (ws, r) in layout.ws_dots.into_iter().enumerate() {
                if r.contains_point(px, py) {
                    return Some(2 + ws as u8);
                }
            }
            if !layout.tiling_pill.is_empty() && layout.tiling_pill.contains_point(px, py) {
                return Some(6);
            }
            if !layout.clock.is_empty() && layout.clock.contains_point(px, py) {
                return Some(7);
            }
            for (idx, r) in layout.tray.into_iter().enumerate() {
                if r.contains_point(px, py) {
                    return Some(8 + idx as u8);
                }
            }
            None
        }
        ShellLayoutMode::FullTaskbar => {
            let layout = compute_full_taskbar_layout(desktop)?;
            if !layout.bar.contains_point(px, py) {
                return None;
            }
            if layout.overview.contains_point(px, py) {
                return Some(1);
            }
            if layout.search.contains_point(px, py) {
                return Some(15);
            }
            for (ws, r) in layout.ws_dots.into_iter().enumerate() {
                if r.contains_point(px, py) {
                    return Some(2 + ws as u8);
                }
            }
            if layout.clock.contains_point(px, py) {
                return Some(7);
            }
            for (idx, r) in layout.tray.into_iter().enumerate() {
                if r.contains_point(px, py) {
                    return Some(8 + idx as u8);
                }
            }
            None
        }
    }
}

pub(super) fn hit_dock_tile_index(desktop: &Desktop, px: i32, py: i32) -> Option<usize> {
    let tiles = match desktop.shell_config.layout_mode {
        ShellLayoutMode::FloatingDock => compute_floating_dock_layout(desktop)?.tiles,
        ShellLayoutMode::FullTaskbar => compute_full_taskbar_layout(desktop)?.tiles,
    };
    if let Some(i) = tiles.pinned.iter().position(|r| r.contains_point(px, py)) {
        return Some(i);
    }
    tiles
        .unpinned
        .iter()
        .position(|&(_, r)| r.contains_point(px, py))
        .map(|j| DOCK_PINNED_APPS.len() + j)
}

pub(super) fn unpinned_tile_rects(desktop: &Desktop) -> Vec<(WindowId, Rect)> {
    match desktop.shell_config.layout_mode {
        ShellLayoutMode::FloatingDock => {
            compute_floating_dock_layout(desktop).map(|l| l.tiles.unpinned)
        }
        ShellLayoutMode::FullTaskbar => {
            compute_full_taskbar_layout(desktop).map(|l| l.tiles.unpinned)
        }
    }
    .unwrap_or_default()
}

pub(super) fn full_taskbar_overview_rect(desktop: &Desktop) -> Option<Rect> {
    compute_full_taskbar_layout(desktop).map(|l| l.overview)
}
pub(super) fn full_taskbar_search_rect(desktop: &Desktop) -> Option<Rect> {
    compute_full_taskbar_layout(desktop).map(|l| l.search)
}
pub(super) fn full_taskbar_clock_rect(desktop: &Desktop) -> Option<Rect> {
    compute_full_taskbar_layout(desktop).map(|l| l.clock)
}

pub(super) fn dock_hover_dirty_rect(desktop: &Desktop) -> Option<Rect> {
    let dock = dock_rect(desktop)?;
    let y = dock
        .y
        .saturating_sub(dp(40, desktop.chrome_scale_pct()) as i32)
        .max(0);
    Some(Rect::new(
        0,
        y,
        desktop.width(),
        (desktop.height() as i32 - y).max(0) as u32,
    ))
}

impl Desktop {
    pub fn top_bar_is_hidden(&self) -> bool {
        top_bar_is_hidden(self)
    }
    pub fn top_bar_is_docked(&self) -> bool {
        top_bar_is_docked(self)
    }
    pub fn top_bar_rect(&self) -> Option<Rect> {
        top_bar_rect(self)
    }
    pub fn dock_is_hidden(&self) -> bool {
        dock_is_hidden(self)
    }
    pub fn dock_rect(&self) -> Option<Rect> {
        dock_rect(self)
    }
    pub fn work_area(&self) -> Rect {
        work_area(self)
    }

    pub fn dock_launcher_rect(&self, idx: usize) -> Option<Rect> {
        if idx >= DOCK_PINNED_APPS.len() {
            return None;
        }
        let r = match self.shell_config.layout_mode {
            ShellLayoutMode::FloatingDock => compute_floating_dock_layout(self)?.tiles.pinned[idx],
            ShellLayoutMode::FullTaskbar => compute_full_taskbar_layout(self)?.tiles.pinned[idx],
        };
        (!r.is_empty()).then_some(r)
    }

    pub fn dock_launcher_rect_by_id(&self, id: &str) -> Option<Rect> {
        self.dock_launcher_rect(dock_launcher_id_to_index(id)?)
    }

    pub fn workspace_dot_rect(&self, ws: usize) -> Option<Rect> {
        if ws >= WORKSPACE_COUNT as usize {
            return None;
        }
        let r = match self.shell_config.layout_mode {
            ShellLayoutMode::FloatingDock => compute_top_bar_layout(self)?.ws_dots[ws],
            ShellLayoutMode::FullTaskbar => compute_full_taskbar_layout(self)?.ws_dots[ws],
        };
        (!r.is_empty()).then_some(r)
    }

    pub fn tray_icon_rect(&self, idx: usize) -> Option<Rect> {
        if idx >= TRAY_COUNT {
            return None;
        }
        let r = match self.shell_config.layout_mode {
            ShellLayoutMode::FloatingDock => compute_top_bar_layout(self)?.tray[idx],
            ShellLayoutMode::FullTaskbar => compute_full_taskbar_layout(self)?.tray[idx],
        };
        (!r.is_empty()).then_some(r)
    }

    pub fn top_bar_clock_rect(&self) -> Option<Rect> {
        let r = compute_top_bar_layout(self)?.clock;
        (!r.is_empty()).then_some(r)
    }

    pub fn top_bar_overview_rect(&self) -> Option<Rect> {
        let r = compute_top_bar_layout(self)?.overview;
        (!r.is_empty()).then_some(r)
    }

    /// Returns the clickable copper `[Tiling]` pill rectangle in the Top Bar when per-workspace
    /// Auto-Tiling is enabled on the active workspace.
    pub fn top_bar_tiling_pill_rect(&self) -> Option<Rect> {
        let r = compute_top_bar_layout(self)?.tiling_pill;
        (!r.is_empty()).then_some(r)
    }

    pub fn taskbar_pill_rect(&self, id: WindowId) -> Option<Rect> {
        let win = self.window(id)?;
        if win.workspace != self.active_workspace
            || (win.flags & (WIN_FLAG_OVERLAY | WIN_FLAG_FULLSCREEN)) != 0
        {
            return None;
        }
        if let Some(pinned_idx) = pinned_index_for_window(&win.title) {
            return self.dock_launcher_rect(pinned_idx);
        }
        unpinned_tile_rects(self)
            .into_iter()
            .find(|&(wid, _)| wid == id)
            .map(|(_, rect)| rect)
    }
}

pub(super) fn render_shell_bars(desktop: &mut Desktop) {
    match desktop.shell_config.layout_mode {
        ShellLayoutMode::FloatingDock => {
            render_top_bar(desktop);
            render_floating_dock(desktop);
        }
        ShellLayoutMode::FullTaskbar => render_full_taskbar(desktop),
    }
}

pub(super) fn render_shell_bars_for_overview(desktop: &mut Desktop) {
    match desktop.shell_config.layout_mode {
        ShellLayoutMode::FloatingDock => render_top_bar(desktop),
        ShellLayoutMode::FullTaskbar => render_full_taskbar(desktop),
    }
}

pub(super) fn top_bar_shadow_bounds(desktop: &Desktop) -> Option<Rect> {
    let bar = top_bar_rect(desktop)?;
    let expanded = if top_bar_is_docked(desktop) {
        bar
    } else {
        ShadowElevation::Floating.expand_bounds_scaled(bar, desktop.display_scale)
    };
    expanded.intersect(desktop.surface.bounds())
}

pub(super) fn dock_shadow_bounds(desktop: &Desktop) -> Option<Rect> {
    let bar = dock_rect(desktop)?;
    let mut bounds = if desktop.shell_config.layout_mode == ShellLayoutMode::FloatingDock {
        ShadowElevation::Floating.expand_bounds_scaled(bar, desktop.display_scale)
    } else {
        bar
    };
    if desktop.shell_config.layout_mode == ShellLayoutMode::FloatingDock
        && desktop.hovered_dock_idx.is_some()
    {
        let s = desktop.chrome_scale_pct();
        let tip_h = dp(56, s);
        let tip_band = Rect::new(
            0,
            bar.y.saturating_sub(tip_h as i32).max(0),
            desktop.width(),
            tip_h,
        );
        bounds = bounds.union(tip_band);
    }
    bounds.intersect(desktop.surface.bounds())
}

/// Renders the Aurora Forge v5 Adaptive Frosted Glass Top Bar (`FloatingDock` mode).
pub fn render_top_bar(desktop: &mut Desktop) {
    let clip = desktop.surface.bounds();
    render_top_bar_clipped(desktop, clip);
}

/// Renders the Top Bar strictly clipped to `clip`.
pub(super) fn render_top_bar_clipped(desktop: &mut Desktop, clip: Rect) {
    let Some(clip) = clip.intersect(desktop.surface.bounds()) else {
        return;
    };
    let Some(layout) = compute_top_bar_layout(desktop) else {
        return;
    };
    let s = desktop.chrome_scale_pct();
    let pal = desktop.shell_palette();
    let radii = if layout.docked {
        [0; 4]
    } else {
        [dp(TOP_BAR_FLOAT_RADIUS_DP, s); 4]
    };
    let shadow = (!layout.docked).then_some(ShadowElevation::Floating);
    draw_glass_surface_clipped(desktop, layout.bar, radii, shadow, &pal, clip);
    if layout.bar.intersect(clip).is_none() {
        return;
    }
    let ov_active = desktop.m92.active_overlay == super::ShellOverlayKind::MissionControl;
    let ov_hov = layout
        .overview
        .contains_point(desktop.pointer.x, desktop.pointer.y);
    if ov_active || ov_hov {
        crate::draw::fill_rounded_rect_clipped(
            &mut desktop.surface,
            layout.overview,
            dp(6, s),
            if ov_active {
                pal.accent_subtle
            } else {
                pal.capsule_hover
            },
            clip,
        );
    }
    if layout.overview.w >= dp(52, s) {
        let icon_box = Rect::new(
            layout.overview.x + dp(4, s) as i32,
            layout.overview.y,
            dp(18, s),
            layout.overview.h,
        );
        draw_centered_icon_clipped(
            desktop,
            icon_box,
            IconId::HexLogo,
            dp(15, s),
            pal.accent,
            clip,
        );
        let lx = icon_box.right() + dp(3, s) as i32;
        let lw = layout
            .overview
            .right()
            .saturating_sub(lx + dp(4, s) as i32)
            .max(0) as u32;
        if lw >= 12
            && let Some(lclip) =
                Rect::new(lx, layout.overview.y, lw, layout.overview.h).intersect(clip)
        {
            let lpx = dp(11, s).min(layout.overview.h.saturating_sub(4).max(8));
            let ly = layout.overview.y
                + desktop
                    .typography
                    .vertical_center_y(FontFamily::Sans, lpx, 0, layout.overview.h)
                    as i32;
            let _ = desktop.typography.draw_text_weighted(
                &mut desktop.surface,
                FontFamily::Sans,
                FontWeight::Medium,
                lpx,
                lx,
                ly,
                "Apps",
                if ov_active {
                    pal.accent
                } else {
                    pal.text_primary
                },
                Some(lclip),
            );
        }
    } else {
        draw_centered_icon_clipped(
            desktop,
            layout.overview,
            IconId::HexLogo,
            dp(16, s),
            pal.accent,
            clip,
        );
    }

    if let Some(tclip) = layout.title_rect.intersect(clip) {
        let title = String::from(active_app_title(desktop));
        let px = dp(13, s).min(layout.bar.h.saturating_sub(6).max(8));
        let ty = layout.title_rect.y
            + desktop
                .typography
                .vertical_center_y(FontFamily::Sans, px, 0, layout.title_rect.h)
                as i32;
        let _ = desktop.typography.draw_text_weighted(
            &mut desktop.surface,
            FontFamily::Sans,
            FontWeight::Bold,
            px,
            layout.title_rect.x,
            ty,
            &title,
            pal.text_primary,
            Some(tclip),
        );
    }
    draw_ws_dots_clipped(desktop, layout.ws_dots, &pal, s, clip);
    draw_tiling_pill_clipped(desktop, layout.tiling_pill, &pal, s, clip);
    draw_clock_pill_clipped(desktop, layout.clock, layout.compact_clock, &pal, s, clip);
    draw_tray_icons_clipped(desktop, layout.tray, &pal, s, clip);
}

/// Renders the Aurora Forge v5 Floating Frosted Glass Dock (`FloatingDock` mode).
pub fn render_floating_dock(desktop: &mut Desktop) {
    let clip = desktop.surface.bounds();
    render_floating_dock_clipped(desktop, clip);
}

/// Renders the Floating Dock (and any active hover tooltip) strictly clipped to `clip`.
pub(super) fn render_floating_dock_clipped(desktop: &mut Desktop, clip: Rect) {
    let Some(clip) = clip.intersect(desktop.surface.bounds()) else {
        return;
    };
    let Some(layout) = compute_floating_dock_layout(desktop) else {
        return;
    };
    let s = desktop.chrome_scale_pct();
    let pal = desktop.shell_palette();
    draw_glass_surface_clipped(
        desktop,
        layout.bar,
        [dp(DOCK_RADIUS_DP, s); 4],
        Some(ShadowElevation::Floating),
        &pal,
        clip,
    );
    draw_app_tiles_clipped(desktop, &layout.tiles, layout.bar, false, &pal, s, clip);
    render_dock_tooltip_clipped(desktop, &layout, &pal, clip);
}

/// Renders the Aurora Forge v5 edge-to-edge `44dp` Full Taskbar (`FullTaskbar` mode).
pub fn render_full_taskbar(desktop: &mut Desktop) {
    let clip = desktop.surface.bounds();
    render_full_taskbar_clipped(desktop, clip);
}

/// Renders the Full Taskbar strictly clipped to `clip`.
pub(super) fn render_full_taskbar_clipped(desktop: &mut Desktop, clip: Rect) {
    let Some(clip) = clip.intersect(desktop.surface.bounds()) else {
        return;
    };
    let Some(layout) = compute_full_taskbar_layout(desktop) else {
        return;
    };
    if layout.bar.intersect(clip).is_none() {
        return;
    }
    let s = desktop.chrome_scale_pct();
    let pal = desktop.shell_palette();
    draw_glass_surface_clipped(desktop, layout.bar, [0; 4], None, &pal, clip);
    let ov_active = desktop.m92.active_overlay == super::ShellOverlayKind::MissionControl;
    let ov_hov = layout
        .overview
        .contains_point(desktop.pointer.x, desktop.pointer.y);
    if ov_active || ov_hov {
        crate::draw::fill_rounded_rect_clipped(
            &mut desktop.surface,
            layout.overview,
            dp(6, s),
            if ov_active {
                pal.accent_subtle
            } else {
                pal.capsule_hover
            },
            clip,
        );
    }
    draw_centered_icon_clipped(
        desktop,
        layout.overview,
        IconId::HexLogo,
        dp(16, s),
        pal.accent,
        clip,
    );
    if layout
        .search
        .contains_point(desktop.pointer.x, desktop.pointer.y)
    {
        crate::draw::fill_rounded_rect_clipped(
            &mut desktop.surface,
            layout.search,
            dp(6, s),
            pal.capsule_hover,
            clip,
        );
    }
    draw_centered_icon_clipped(
        desktop,
        layout.search,
        IconId::Search,
        dp(16, s),
        pal.text_secondary,
        clip,
    );
    draw_ws_dots_clipped(desktop, layout.ws_dots, &pal, s, clip);
    draw_app_tiles_clipped(desktop, &layout.tiles, layout.bar, true, &pal, s, clip);
    draw_tray_icons_clipped(desktop, layout.tray, &pal, s, clip);
    draw_clock_pill_clipped(desktop, layout.clock, true, &pal, s, clip);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dock_uses_apps_pin_and_browser_label_with_icon_matching() {
        assert_eq!(DOCK_PINNED_APPS[0].id, "launcher");
        assert_eq!(DOCK_PINNED_APPS[0].label, "Apps");
        assert_eq!(DOCK_PINNED_APPS[0].icon, IconId::SnapGrid);
        assert_eq!(dock_launcher_id_to_index("launcher"), Some(0));
        assert_eq!(dock_launcher_id_to_index("apps"), Some(0));

        let entry = DOCK_PINNED_APPS
            .iter()
            .find(|a| a.id == "browser")
            .expect("browser dock entry");
        assert_eq!(entry.label, "Browser");
        assert_eq!(entry.icon, IconId::Browser);
        assert_eq!(
            WindowChrome::app_icon_for_title("Mozilla Firefox"),
            IconId::Browser
        );
        assert_eq!(WindowChrome::app_icon_for_title("Firefox"), IconId::Browser);
        assert_eq!(
            WindowChrome::app_icon_for_title("RusticBrowser Library"),
            IconId::Browser
        );
        assert_eq!(pinned_index_for_window("Mozilla Firefox"), Some(2));
    }

    #[test]
    fn dock_copilot_pin_respects_ai_ui_feature_gate() {
        #[cfg(feature = "ai-ui")]
        {
            assert_eq!(DOCK_PINNED_APPS.len(), 9);
            assert!(DOCK_PINNED_APPS.iter().any(|a| a.id == "ai"));
            assert_eq!(dock_launcher_id_to_index("ai"), Some(6));
            assert_eq!(dock_launcher_id_to_index("settings"), Some(8));
        }
        #[cfg(not(feature = "ai-ui"))]
        {
            assert_eq!(DOCK_PINNED_APPS.len(), 8);
            assert!(!DOCK_PINNED_APPS.iter().any(|a| a.id == "ai"));
            assert_eq!(dock_launcher_id_to_index("ai"), None);
            assert_eq!(dock_launcher_id_to_index("copilot"), None);
            assert_eq!(dock_launcher_id_to_index("guard"), Some(6));
            assert_eq!(dock_launcher_id_to_index("settings"), Some(7));
        }
    }
}
