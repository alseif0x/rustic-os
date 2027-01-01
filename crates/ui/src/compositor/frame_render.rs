// SPDX-License-Identifier: Apache-2.0
//! Per-frame compositor rendering, partial-damage repainting, and client opacity helpers.

use alloc::vec;
use alloc::vec::Vec;

use super::{
    Desktop, DragMode, ShellLayoutMode, ShellOverlayKind, WIN_FLAG_FRAMELESS, WIN_FLAG_FULLSCREEN,
    WIN_FLAG_OVERLAY, Window, WindowCornerMode, WindowId, WindowInteractionState, chrome,
    render::render_v5_window_complete, shell_bar, shell_theme,
};
use crate::anim::Q16_ONE;
use crate::color::blend_argb;
use crate::shadow::ShadowElevation;
use crate::surface::{DamageTracker, Rect, Surface};

struct VisibleWindowPass {
    win_idx: usize,
    visual_bounds: Rect,
    corner_mode: WindowCornerMode,
    shadow_b: Rect,
    client_opaque: bool,
    animating: bool,
    alpha_u8: u8,
    inner: Option<Rect>,
    interaction: WindowInteractionState,
}

fn alpha_q16_to_u8(alpha_q16: i32) -> u8 {
    let clamped = alpha_q16.clamp(0, Q16_ONE);
    ((clamped * 255 + (Q16_ONE / 2)) / Q16_ONE).clamp(0, 255) as u8
}

/// Splits `rect \ occ` into up to 4 non-overlapping rectangular bands so occluded wallpaper and
/// lower windows never overdraw underneath an opaque higher window's interior.
fn subtract_rect(rect: Rect, occ: Rect) -> ([Rect; 4], usize) {
    let Some(cut) = rect.intersect(occ) else {
        return ([rect, Rect::default(), Rect::default(), Rect::default()], 1);
    };
    if cut == rect {
        return ([Rect::default(); 4], 0);
    }
    let mut out = [Rect::default(); 4];
    let mut n = 0usize;
    if cut.y > rect.y {
        out[n] = Rect::new(rect.x, rect.y, rect.w, (cut.y - rect.y) as u32);
        n += 1;
    }
    if cut.bottom() < rect.bottom() {
        out[n] = Rect::new(
            rect.x,
            cut.bottom(),
            rect.w,
            (rect.bottom() - cut.bottom()) as u32,
        );
        n += 1;
    }
    if cut.x > rect.x {
        out[n] = Rect::new(rect.x, cut.y, (cut.x - rect.x) as u32, cut.h);
        n += 1;
    }
    if cut.right() < rect.right() {
        out[n] = Rect::new(
            cut.right(),
            cut.y,
            (rect.right() - cut.right()) as u32,
            cut.h,
        );
        n += 1;
    }
    (out, n)
}

/// Subtracts every intersecting opaque rectangle in `occluders` from `base`, returning the
/// remaining non-overlapping visible sub-rectangles (capped at 16 fragments to stay O(1)).
fn subtract_occluders(base: Rect, occluders: &[Rect]) -> Vec<Rect> {
    const MAX_FRAGMENTS: usize = 16;
    if base.is_empty() {
        return Vec::new();
    }
    let mut visible = vec![base];
    let mut next = Vec::with_capacity(8);
    for &occ in occluders {
        if visible.is_empty() {
            break;
        }
        if base.intersect(occ).is_none() {
            continue;
        }
        next.clear();
        for &r in &visible {
            let (parts, count) = subtract_rect(r, occ);
            if next.len() + count > MAX_FRAGMENTS {
                return visible;
            }
            next.extend_from_slice(&parts[..count]);
        }
        core::mem::swap(&mut visible, &mut next);
    }
    visible
}

fn save_surface_rect(surface: &Surface, rect: Rect) -> Vec<u32> {
    let stride = surface.width() as usize;
    let src = surface.pixels();
    let x0 = rect.x as usize;
    let y0 = rect.y as usize;
    let cols = rect.w as usize;
    let rows = rect.h as usize;
    let mut saved = Vec::with_capacity(cols.saturating_mul(rows));
    for row in y0..(y0 + rows) {
        let start = row * stride + x0;
        saved.extend_from_slice(&src[start..start + cols]);
    }
    saved
}

fn blend_surface_rect_alpha(surface: &mut Surface, rect: Rect, saved: &[u32], alpha_u8: u8) {
    let stride = surface.width() as usize;
    let dst = surface.pixels_mut();
    let x0 = rect.x as usize;
    let y0 = rect.y as usize;
    let cols = rect.w as usize;
    let rows = rect.h as usize;
    let a_mask = u32::from(alpha_u8) << 24;
    for row in 0..rows {
        let d_start = (y0 + row) * stride + x0;
        let s_start = row * cols;
        for col in 0..cols {
            let bg = saved[s_start + col];
            let fg = dst[d_start + col];
            if fg != bg {
                dst[d_start + col] = blend_argb(a_mask | (fg & 0x00FF_FFFF), bg);
            }
        }
    }
}

impl Desktop {
    pub(super) fn is_client_opaque(&self, id: WindowId) -> bool {
        self.opaque_clients.contains(&id)
    }

    pub(super) fn set_client_opaque_flag(&mut self, id: WindowId, opaque: bool) {
        if opaque {
            if !self.opaque_clients.contains(&id) {
                self.opaque_clients.push(id);
            }
        } else {
            self.opaque_clients.retain(|&wid| wid != id);
        }
    }

    fn window_opaque_inner_rect(
        &self,
        win: &Window,
        corner_mode: WindowCornerMode,
    ) -> Option<Rect> {
        if !win.visible || win.workspace != self.active_workspace || !self.is_client_opaque(win.id)
        {
            return None;
        }
        let client = win.client_surface.as_ref()?;
        let scale = self.chrome_scale_pct();
        if (win.flags & WIN_FLAG_FULLSCREEN) != 0 {
            return (client.width() >= win.bounds.w && client.height() >= win.bounds.h)
                .then_some(win.bounds);
        }
        if (win.flags & (WIN_FLAG_FRAMELESS | WIN_FLAG_OVERLAY)) != 0 {
            let r = chrome::v5_window_radii(win.flags, corner_mode, scale)
                .into_iter()
                .max()
                .unwrap_or(0);
            if client.width() < win.bounds.w
                || client.height() < win.bounds.h
                || win.bounds.w <= 2
                || win.bounds.h <= r.saturating_mul(2).saturating_add(2)
            {
                return None;
            }
            return Some(Rect::new(
                win.bounds.x.saturating_add(1),
                win.bounds.y.saturating_add_unsigned(r.saturating_add(1)),
                win.bounds.w.saturating_sub(2),
                win.bounds
                    .h
                    .saturating_sub(r.saturating_mul(2).saturating_add(2)),
            ));
        }
        let client_rect = self.window_client_rect(win);
        if client.width() < client_rect.w || client.height() < client_rect.h {
            return None;
        }
        let radii = chrome::v5_window_radii(win.flags, corner_mode, scale);
        let top_inset = if super::chrome_csd::is_unified_header(win.flags) {
            shell_theme::dp(super::chrome_csd::CSD_HEADER_HEIGHT_DP, scale)
        } else {
            0
        };
        let bot_r = radii[2].max(radii[3]);
        if client_rect.h <= top_inset.saturating_add(bot_r) {
            return None;
        }
        Some(Rect::new(
            client_rect.x,
            client_rect.y.saturating_add_unsigned(top_inset),
            client_rect.w,
            client_rect.h - top_inset - bot_r,
        ))
    }

    fn can_partial_repaint(&self) -> bool {
        if self.full_dirty
            || self.full_renders == 0
            || self.a11y.high_contrast
            || self.a11y.screen_reader
            || self.a11y.magnifier_pct > 100
            || self.wallpaper_cache.is_none()
            || !matches!(
                self.m92.active_overlay,
                ShellOverlayKind::None | ShellOverlayKind::ControlCenter
            )
            || self.m92.drawer_slide_q16() > 0
            || self.m92.perf_hud_enabled
            || self.alt_tab.is_some()
            || self.has_trusted_prompt()
            || matches!(self.drag, Some(DragMode::FileDrop { active: true, .. }))
            || self.snap_assist_rect().is_some()
            || self.last_damage.is_empty()
        {
            return false;
        }
        if self.m92.active_overlay == ShellOverlayKind::ControlCenter
            && let Some(cc_b) = self.control_center_visual_shadow_bounds()
            && self
                .last_damage
                .iter()
                .any(|&clip| cc_b.intersect(clip).is_some() && !clip.contains_rect(cc_b))
        {
            return false;
        }
        if let Some(sb) = self.top_snap_bar_shadow_bounds()
            && self
                .last_damage
                .iter()
                .any(|&clip| sb.intersect(clip).is_some() && !clip.contains_rect(sb))
        {
            return false;
        }
        let screen = self.surface.bounds();
        let screen_area = u64::from(screen.w).saturating_mul(u64::from(screen.h));
        if screen_area == 0 {
            return false;
        }
        let dirty_area: u64 = self
            .last_damage
            .iter()
            .map(|r| u64::from(r.w).saturating_mul(u64::from(r.h)))
            .sum();
        dirty_area.saturating_mul(10) < screen_area.saturating_mul(9)
    }

    /// Composites pending changes onto the desktop surface and returns the surface alongside
    /// the drained dirty rectangles from this render pass.
    pub fn render(&mut self) -> (&Surface, &[Rect]) {
        if self.can_fast_cursor_render() {
            self.render_cursor_fast_path();
            return (&self.surface, &self.last_damage);
        }

        self.enqueue_pending_cursor_damage();
        self.last_damage = self.damage.take_damage();
        let screen = self.surface.bounds();
        self.last_damage.retain_mut(|r| {
            if let Some(clamped) = r.intersect(screen) {
                *r = clamped;
                true
            } else {
                false
            }
        });
        DamageTracker::coalesce_rects(&mut self.last_damage);
        if self.last_damage.is_empty() && !self.full_dirty {
            self.cursor_only_dirty = false;
            return (&self.surface, &self.last_damage);
        }

        self.ensure_wallpaper_cache();
        let palette = self.shell_palette();

        if self.can_partial_repaint() {
            let _ = self.cursor_save.restore(&mut self.surface);
            let a11y = self.a11y;
            let scale_pct = self.chrome_scale_pct().min(u32::from(u16::MAX)) as u16;
            let controls_side = self.shell_config.controls_side;
            let pad = shell_theme::dp(48, u32::from(scale_pct)) as i32;
            let vis_windows: Vec<VisibleWindowPass> = self
                .windows
                .iter()
                .enumerate()
                .filter_map(|(idx, win)| {
                    let minimizing = !win.visible && self.is_window_minimizing_anim(win.id);
                    if (!win.visible && !minimizing) || win.workspace != self.active_workspace {
                        return None;
                    }
                    let visual_bounds = self.window_render_bounds(win);
                    let alpha_u8 = alpha_q16_to_u8(self.window_visual_alpha_q16(win.id));
                    if alpha_u8 == 0 {
                        return None;
                    }
                    let animating = visual_bounds != win.bounds || minimizing;
                    let corner_mode = if animating && (win.flags & WIN_FLAG_FULLSCREEN) == 0 {
                        WindowCornerMode::Floating
                    } else {
                        self.window_corner_mode(win)
                    };
                    let shadow_b = Rect::new(
                        visual_bounds.x.saturating_sub(pad),
                        visual_bounds.y.saturating_sub(pad),
                        visual_bounds
                            .w
                            .saturating_add((pad as u32).saturating_mul(2)),
                        visual_bounds
                            .h
                            .saturating_add((pad as u32).saturating_mul(2)),
                    )
                    .intersect(screen)?;
                    let client_opaque = self.is_client_opaque(win.id);
                    let inner = if animating || alpha_u8 < 255 {
                        None
                    } else {
                        self.window_opaque_inner_rect(win, corner_mode)
                    };
                    let interaction = self.window_interaction_state(win);
                    Some(VisibleWindowPass {
                        win_idx: idx,
                        visual_bounds,
                        corner_mode,
                        shadow_b,
                        client_opaque,
                        animating,
                        alpha_u8,
                        inner,
                        interaction,
                    })
                })
                .collect();
            let top_bounds = shell_bar::top_bar_shadow_bounds(self);
            let dock_bounds = shell_bar::dock_shadow_bounds(self);
            let notif_bounds = self.notifications_shadow_bounds();
            let resize_pill_bounds = self.resize_dimension_pill_shadow_bounds();
            let snap_preview_bounds = self.snap_preview_bounds();
            let top_snap_bar_bounds = self.top_snap_bar_shadow_bounds();
            let cc_bounds = (self.m92.active_overlay == ShellOverlayKind::ControlCenter)
                .then(|| self.control_center_visual_shadow_bounds())
                .flatten();
            let ctx_bounds = self.context_menu.and_then(|m| {
                ShadowElevation::Floating
                    .expand_bounds_scaled(m.rect, self.display_scale)
                    .intersect(screen)
            });
            let wmenu_bounds = self.window_menu.and_then(|m| {
                ShadowElevation::Floating
                    .expand_bounds_scaled(m.rect, self.display_scale)
                    .intersect(screen)
            });
            let dmenu_bounds = self.dock_menu.as_ref().and_then(|m| {
                ShadowElevation::Floating
                    .expand_bounds_scaled(m.rect, self.display_scale)
                    .intersect(screen)
            });
            let osd_bounds = self.osd_shadow_bounds();
            let hung_bounds = self.hung_app_shadow_bounds();
            let tray_bounds = self.active_tray_popup_visual_rect().and_then(|r| {
                ShadowElevation::Floating
                    .expand_bounds_scaled(r, self.display_scale)
                    .intersect(screen)
            });
            let all_opaque_inners: Vec<Rect> = vis_windows.iter().filter_map(|p| p.inner).collect();
            let dirty_rects = self.last_damage.clone();

            for clip in dirty_rects {
                let start_idx = vis_windows
                    .iter()
                    .enumerate()
                    .rev()
                    .find_map(|(pos, pass)| {
                        pass.inner
                            .is_some_and(|r| r.contains_rect(clip))
                            .then_some(pos)
                    });
                if start_idx.is_none()
                    && let Some(ref wp) = self.wallpaper_cache
                {
                    let wp_bands = subtract_occluders(clip, &all_opaque_inners);
                    let stride = self.surface.width() as usize;
                    let src = wp.pixels();
                    let dst = self.surface.pixels_mut();
                    for band in wp_bands {
                        let x0 = band.x as usize;
                        let cols = band.w as usize;
                        let y0 = band.y as usize;
                        let rows = band.h as usize;
                        for row in y0..(y0 + rows) {
                            let start = row * stride + x0;
                            rustic_simd_blit::copy_u32(
                                &mut dst[start..start + cols],
                                &src[start..start + cols],
                            );
                        }
                    }
                }
                let begin = start_idx.unwrap_or(0);
                let mut higher_occs: Vec<Rect> = Vec::with_capacity(8);
                for (pos, pass) in vis_windows.iter().enumerate().skip(begin) {
                    let Some(win_vis) = pass.shadow_b.intersect(clip) else {
                        continue;
                    };
                    higher_occs.clear();
                    for higher in &vis_windows[pos + 1..] {
                        if let Some(ir) = higher.inner
                            && ir.intersect(win_vis).is_some()
                        {
                            higher_occs.push(ir);
                        }
                    }
                    let exposed = subtract_occluders(win_vis, &higher_occs);
                    if exposed.is_empty() {
                        continue;
                    }
                    let orig_bounds = self.windows[pass.win_idx].bounds;
                    if pass.visual_bounds != orig_bounds {
                        self.windows[pass.win_idx].bounds = pass.visual_bounds;
                    }
                    for sub_clip in exposed {
                        let saved_bg = (pass.alpha_u8 < 255)
                            .then(|| save_surface_rect(&self.surface, sub_clip));
                        render_v5_window_complete(
                            &mut self.surface,
                            &mut self.typography,
                            &mut self.icon_atlas,
                            &mut self.shadow_cache,
                            &palette,
                            &self.windows[pass.win_idx],
                            pass.corner_mode,
                            controls_side,
                            pass.interaction,
                            a11y,
                            scale_pct,
                            pass.client_opaque,
                            pass.animating,
                            sub_clip,
                        );
                        if let Some(ref bg) = saved_bg {
                            blend_surface_rect_alpha(
                                &mut self.surface,
                                sub_clip,
                                bg,
                                pass.alpha_u8,
                            );
                        }
                    }
                    if pass.visual_bounds != orig_bounds {
                        self.windows[pass.win_idx].bounds = orig_bounds;
                    }
                }
                if resize_pill_bounds.is_some_and(|b| b.intersect(clip).is_some()) {
                    self.render_resize_dimension_pill_clipped(clip);
                }
                if snap_preview_bounds.is_some_and(|b| b.intersect(clip).is_some()) {
                    self.render_snap_preview_clipped(clip);
                }
                if top_snap_bar_bounds.is_some_and(|b| b.intersect(clip).is_some()) {
                    self.render_top_snap_bar();
                }
                if top_bounds.is_some_and(|b| b.intersect(clip).is_some())
                    && self.shell_config.layout_mode == ShellLayoutMode::FloatingDock
                {
                    shell_bar::render_top_bar_clipped(self, clip);
                }
                if dock_bounds.is_some_and(|b| b.intersect(clip).is_some()) {
                    match self.shell_config.layout_mode {
                        ShellLayoutMode::FloatingDock => {
                            shell_bar::render_floating_dock_clipped(self, clip);
                        }
                        ShellLayoutMode::FullTaskbar => {
                            shell_bar::render_full_taskbar_clipped(self, clip);
                        }
                    }
                }
                if notif_bounds.is_some_and(|b| b.intersect(clip).is_some()) {
                    self.render_notifications_clipped(clip);
                }
                if cc_bounds.is_some_and(|b| b.intersect(clip).is_some()) {
                    self.render_control_center();
                }
                if ctx_bounds.is_some_and(|b| b.intersect(clip).is_some()) {
                    self.render_context_menu_clipped(clip);
                }
                if wmenu_bounds.is_some_and(|b| b.intersect(clip).is_some()) {
                    self.render_window_menu_clipped(clip);
                }
                if dmenu_bounds.is_some_and(|b| b.intersect(clip).is_some()) {
                    self.render_dock_menu_clipped(clip);
                }
                if tray_bounds.is_some_and(|b| b.intersect(clip).is_some()) {
                    self.render_tray_popup_clipped(clip);
                }
                if osd_bounds.is_some_and(|b| b.intersect(clip).is_some()) {
                    self.render_osd_clipped(clip);
                }
                if hung_bounds.is_some_and(|b| b.intersect(clip).is_some()) {
                    self.render_hung_app_dialog_clipped(clip);
                }
            }
            self.finish_full_render_cursor();
            return (&self.surface, &self.last_damage);
        }

        self.cursor_save.clear();
        let fullscreen_occluded = self.m92.active_overlay != ShellOverlayKind::MissionControl
            && self.windows.iter().rev().any(|w| {
                w.visible
                    && w.workspace == self.active_workspace
                    && self.window_visual_alpha_q16(w.id) >= Q16_ONE
                    && self.window_render_bounds(w) == w.bounds
                    && self
                        .window_opaque_inner_rect(w, self.window_corner_mode(w))
                        .is_some_and(|inner| inner.contains_rect(screen))
            });
        if !fullscreen_occluded {
            if self.a11y.high_contrast {
                self.surface.clear(palette.canvas_bg);
            } else if let Some(ref wp) = self.wallpaper_cache {
                rustic_simd_blit::copy_u32(self.surface.pixels_mut(), wp.pixels());
            } else {
                self.surface.clear(palette.canvas_bg);
            }
        }

        if self.m92.active_overlay == ShellOverlayKind::MissionControl {
            self.render_mission_control();
            shell_bar::render_shell_bars_for_overview(self);
        } else {
            let a11y = self.a11y;
            let scale_pct = self.chrome_scale_pct().min(u32::from(u16::MAX)) as u16;
            let controls_side = self.shell_config.controls_side;
            let pad = shell_theme::dp(48, u32::from(scale_pct)) as i32;
            let full_clip = self.surface.bounds();
            let modes: Vec<(
                usize,
                Rect,
                WindowCornerMode,
                bool,
                bool,
                u8,
                WindowInteractionState,
            )> = self
                .windows
                .iter()
                .enumerate()
                .filter_map(|(idx, w)| {
                    let minimizing = !w.visible && self.is_window_minimizing_anim(w.id);
                    if (!w.visible && !minimizing) || w.workspace != self.active_workspace {
                        return None;
                    }
                    let alpha_u8 = alpha_q16_to_u8(self.window_visual_alpha_q16(w.id));
                    if alpha_u8 == 0 {
                        return None;
                    }
                    let visual_bounds = self.window_render_bounds(w);
                    let animating = visual_bounds != w.bounds || minimizing;
                    let corner_mode = if animating && (w.flags & WIN_FLAG_FULLSCREEN) == 0 {
                        WindowCornerMode::Floating
                    } else {
                        self.window_corner_mode(w)
                    };
                    Some((
                        idx,
                        visual_bounds,
                        corner_mode,
                        self.is_client_opaque(w.id),
                        animating,
                        alpha_u8,
                        self.window_interaction_state(w),
                    ))
                })
                .collect();
            for (
                win_idx,
                visual_bounds,
                corner_mode,
                client_opaque,
                animating,
                alpha_u8,
                interaction,
            ) in modes
            {
                let fade_rect = (alpha_u8 < 255)
                    .then(|| {
                        Rect::new(
                            visual_bounds.x.saturating_sub(pad),
                            visual_bounds.y.saturating_sub(pad),
                            visual_bounds
                                .w
                                .saturating_add((pad as u32).saturating_mul(2)),
                            visual_bounds
                                .h
                                .saturating_add((pad as u32).saturating_mul(2)),
                        )
                        .intersect(full_clip)
                    })
                    .flatten();
                let saved_bg = fade_rect.map(|r| save_surface_rect(&self.surface, r));
                let orig_bounds = self.windows[win_idx].bounds;
                if visual_bounds != orig_bounds {
                    self.windows[win_idx].bounds = visual_bounds;
                }
                render_v5_window_complete(
                    &mut self.surface,
                    &mut self.typography,
                    &mut self.icon_atlas,
                    &mut self.shadow_cache,
                    &palette,
                    &self.windows[win_idx],
                    corner_mode,
                    controls_side,
                    interaction,
                    a11y,
                    scale_pct,
                    client_opaque,
                    animating,
                    fade_rect.unwrap_or(full_clip),
                );
                if visual_bounds != orig_bounds {
                    self.windows[win_idx].bounds = orig_bounds;
                }
                if let (Some(r), Some(ref bg)) = (fade_rect, saved_bg) {
                    blend_surface_rect_alpha(&mut self.surface, r, bg, alpha_u8);
                }
            }
            self.render_resize_dimension_pill();
            self.render_snap_preview();
            self.render_snap_assist();
            self.render_top_snap_bar();
            shell_bar::render_shell_bars(self);
        }
        self.render_notifications();
        self.render_m92_overlays();
        self.render_alt_tab_switcher();
        self.render_context_menu();
        self.render_window_menu();
        self.render_dock_menu();
        self.render_tray_popup();
        self.render_osd();
        self.render_a11y_pill();
        self.render_magnifier_lens();
        self.render_file_drag_ghost();
        self.render_hung_app_dialog();
        self.render_trusted_prompt();
        self.finish_full_render_cursor();

        (&self.surface, &self.last_damage)
    }
}
