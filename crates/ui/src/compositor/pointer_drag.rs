// SPDX-License-Identifier: Apache-2.0
//! Pointer motion, hover state transitions, window drag/resize, canvas selection,
//! and cross-window file drag-and-drop for [`Desktop`].

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::icons::CursorShape;

use super::input::{hit_test_node, is_hoverable_client_node, semantic_cursor_for_node};
use super::shell_bar::{
    dock_edge_reveal_band_px, dock_hover_dirty_rect, dock_nominal_top_y, has_active_fullscreen,
    hit_dock_tile_index, hit_shell_bar_hover_item, is_window_maximized,
};
use super::shell_theme::{ShellLayoutMode, dp};
use super::snap_tiling::{compute_edge_resize_bounds, edge_snap_at};
use super::*;

impl Desktop {
    pub(super) fn handle_left_button_up(&mut self, outcomes: &mut Vec<DesktopOutcome>) {
        self.pointer.left_down = false;
        let (px, py) = (self.pointer.x, self.pointer.y);
        let pressed = self.pressed_node.take();
        let was_pressed_inside = core::mem::replace(&mut self.pressed_inside, false);
        if let Some((pwid, pnid)) = pressed
            && was_pressed_inside
        {
            self.mark_node_dirty(pwid, pnid);
        }
        if self.handle_mission_control_up(px, py, outcomes) {
            return;
        }
        let preview = self.snap_preview.take();
        let top_bar_zone = self.m92.top_snap_bar_hover.take();
        let top_bar_was_active = self.m92.top_snap_bar_active;
        self.m92.top_snap_bar_active = false;
        self.m92.brightness_dragging = false;
        match self.drag.take() {
            Some(DragMode::VolumeSlider { .. }) => {}
            Some(DragMode::CanvasSelect {
                id,
                node_id,
                dragged,
                ..
            }) => {
                if dragged {
                    self.last_client_click = None;
                } else if let Some((cx, cy)) = self.window(id).and_then(|win| {
                    if !win.visible || win.workspace != self.active_workspace {
                        return None;
                    }
                    let client = self.window_client_rect(win);
                    client
                        .contains_point(px, py)
                        .then(|| (px.saturating_sub(client.x), py.saturating_sub(client.y)))
                }) {
                    self.record_client_click_streak(id, node_id, px, py, cx, cy, outcomes);
                } else {
                    self.last_client_click = None;
                }
            }
            Some(DragMode::Move {
                id, origin_bounds, ..
            }) => {
                if let Some(ext_zone) = top_bar_zone {
                    self.mark_full_dirty();
                    if let Some(win) = self.windows.iter_mut().find(|w| w.id == id)
                        && win.restore_bounds.is_none()
                    {
                        win.restore_bounds = Some(origin_bounds);
                    }
                    if let Ok(new_bounds) = self.snap_window_extended(id, ext_zone, true) {
                        self.emit_window_resize_outcomes(id, new_bounds, outcomes);
                    }
                } else if let Some(snap) = preview {
                    self.mark_full_dirty();
                    if let Some(win) = self.windows.iter_mut().find(|w| w.id == id)
                        && win.restore_bounds.is_none()
                    {
                        win.restore_bounds = Some(origin_bounds);
                    }
                    if let Ok(new_bounds) = self.snap_window(id, snap) {
                        self.emit_window_resize_outcomes(id, new_bounds, outcomes);
                    }
                } else if top_bar_was_active {
                    self.mark_full_dirty();
                }
            }
            Some(DragMode::Resize { id, .. }) => {
                if let Some((bounds, flags)) = self.window(id).map(|w| (w.bounds, w.flags)) {
                    // Erase the floating resize dimension badge on release and emit immediate final resize.
                    self.mark_window_dirty(bounds, flags);
                    outcomes.push(DesktopOutcome::WindowResized {
                        id,
                        w: bounds.w,
                        h: bounds.h,
                    });
                    let client = self.window_client_rect_scaled(id, bounds);
                    outcomes.push(DesktopOutcome::Action(ActionEvent {
                        window_id: id,
                        node_id: 0,
                        action: String::from("resize"),
                        arg: format!("{}x{}", client.w, client.h),
                    }));
                }
                let partners = core::mem::take(&mut self.paired_resize_partners);
                for pid in partners {
                    if let Some(bounds) = self.window(pid).map(|w| w.bounds) {
                        outcomes.push(DesktopOutcome::WindowResized {
                            id: pid,
                            w: bounds.w,
                            h: bounds.h,
                        });
                        let client = self.window_client_rect_scaled(pid, bounds);
                        outcomes.push(DesktopOutcome::Action(ActionEvent {
                            window_id: pid,
                            node_id: 0,
                            action: String::from("resize"),
                            arg: format!("{}x{}", client.w, client.h),
                        }));
                    }
                }
            }
            Some(DragMode::FileDrop {
                source_win,
                path,
                active: true,
                ..
            }) => {
                self.mark_full_dirty();
                let (px, py) = (self.pointer.x, self.pointer.y);
                let target_id = self
                    .windows
                    .iter()
                    .rev()
                    .find(|w| {
                        w.visible
                            && w.workspace == self.active_workspace
                            && w.id != source_win
                            && w.bounds.contains_point(px, py)
                    })
                    .map(|w| w.id);
                if let Some(tid) = target_id {
                    if self.activate_window(tid).is_ok() {
                        outcomes.push(DesktopOutcome::WindowActivated(tid));
                    }
                    outcomes.push(DesktopOutcome::Action(ActionEvent {
                        window_id: tid,
                        node_id: 0,
                        action: String::from("drop_file"),
                        arg: path,
                    }));
                }
            }
            Some(DragMode::FileDrop { active: false, .. }) | None => {
                if let Some((pwid, pnid)) = pressed {
                    let hit_rel = self.window(pwid).and_then(|win| {
                        if !win.visible || win.workspace != self.active_workspace {
                            return None;
                        }
                        let node = win.tree.get(pnid)?;
                        if node.is_disabled() || node.bounds.is_empty() {
                            return None;
                        }
                        let client = self.window_client_rect(win);
                        let abs = Rect::new(
                            client.x.saturating_add(node.bounds.x),
                            client.y.saturating_add(node.bounds.y),
                            node.bounds.w,
                            node.bounds.h,
                        );
                        (client.contains_point(px, py) && abs.contains_point(px, py))
                            .then(|| (px.saturating_sub(client.x), py.saturating_sub(client.y)))
                    });
                    if let Some((cx, cy)) = hit_rel {
                        let wants_coords = self
                            .window(pwid)
                            .and_then(|w| w.tree.get(pnid))
                            .is_some_and(|n| {
                                n.actions.iter().any(|a| a == "self_caret" || a == "drag")
                            });
                        let click_arg = if wants_coords {
                            if self.modifiers.shift {
                                format!("{cx},{cy},shift")
                            } else {
                                format!("{cx},{cy}")
                            }
                        } else {
                            String::new()
                        };
                        outcomes.push(DesktopOutcome::Action(ActionEvent {
                            window_id: pwid,
                            node_id: pnid,
                            action: String::from("click"),
                            arg: click_arg,
                        }));
                        self.record_client_click_streak(pwid, pnid, px, py, cx, cy, outcomes);
                    } else {
                        self.last_client_click = None;
                    }
                }
                if preview.is_some() {
                    self.mark_full_dirty();
                }
            }
        }
        self.update_hover_states(px, py);
    }

    pub(super) fn update_hover_states(&mut self, px: i32, py: i32) {
        let scale = self.chrome_scale_pct();

        // 1. Intelligent Dodge bottom-edge reveal for FloatingDock (`12dp`, i.e. 24px at 2x).
        if self.shell_config.layout_mode == ShellLayoutMode::FloatingDock
            && !has_active_fullscreen(self)
        {
            let reveal_px = dock_edge_reveal_band_px(scale);
            let edge_y = self.height().saturating_sub(reveal_px) as i32;
            let keep_y = dock_nominal_top_y(self).saturating_sub(dp(8, scale) as i32);
            if py >= edge_y {
                if !self.dock_edge_reveal {
                    self.dock_edge_reveal = true;
                    self.mark_shell_bars_dirty();
                }
            } else if self.dock_edge_reveal && py < keep_y {
                self.dock_edge_reveal = false;
                self.mark_shell_bars_dirty();
            }
        } else if self.dock_edge_reveal {
            self.dock_edge_reveal = false;
            self.mark_shell_bars_dirty();
        }

        // 2. Dock/Taskbar tile hover transition (repaints only on transition; skip
        //    allocating layout vectors while pointer is well above the dock band).
        let dock_band_top = dock_nominal_top_y(self).saturating_sub(4);
        let next_dock_hover = if py < dock_band_top && self.hovered_dock_idx.is_none() {
            None
        } else {
            hit_dock_tile_index(self, px, py)
        };
        if next_dock_hover != self.hovered_dock_idx {
            self.hovered_dock_idx = next_dock_hover;
            if let Some(r) = dock_hover_dirty_rect(self) {
                self.mark_clamped_dirty(r);
            } else {
                let h = dp(116, self.chrome_scale_pct()).min(self.surface.height());
                let y = self.surface.height().saturating_sub(h) as i32;
                self.mark_clamped_dirty(Rect::new(0, y, self.surface.width(), h));
            }
        }

        // 2b. Top Bar / FullTaskbar interactive pill hover transition (overview, ws dots,
        //     tiling pill, clock, tray icons); only repaints the bar when hovered target changes.
        let top_band_bottom = dp(TOP_BAR_HEIGHT_DP + TOP_BAR_FLOAT_MARGIN_DP + 2, scale) as i32;
        let in_bar_band = match self.shell_config.layout_mode {
            ShellLayoutMode::FloatingDock => py <= top_band_bottom,
            ShellLayoutMode::FullTaskbar => py >= dock_band_top,
        };
        let next_bar_hover = if !in_bar_band && self.hovered_top_bar_item.is_none() {
            None
        } else {
            hit_shell_bar_hover_item(self, px, py)
        };
        if next_bar_hover != self.hovered_top_bar_item {
            self.hovered_top_bar_item = next_bar_hover;
            match self.shell_config.layout_mode {
                ShellLayoutMode::FloatingDock => {
                    if let Some(r) = self.top_bar_rect() {
                        self.mark_clamped_dirty(r);
                    }
                }
                ShellLayoutMode::FullTaskbar => {
                    if let Some(r) = self.dock_rect() {
                        self.mark_clamped_dirty(r);
                    }
                }
            }
        }

        let over_shell_bar = self
            .top_bar_rect()
            .is_some_and(|r| r.contains_point(px, py))
            || (py >= dock_band_top && self.dock_rect().is_some_and(|r| r.contains_point(px, py)));
        let over_popup = self
            .context_menu
            .is_some_and(|m| m.rect.contains_point(px, py))
            || self
                .window_menu
                .is_some_and(|m| m.rect.contains_point(px, py))
            || self
                .dock_menu
                .as_ref()
                .is_some_and(|m| m.rect.contains_point(px, py))
            || self
                .active_tray_popup_rect()
                .is_some_and(|r| r.contains_point(px, py));

        // 3. Forge Capsules hover + dynamic 8-edge/4-corner resize CursorShape.
        let top_win = if over_shell_bar || over_popup {
            None
        } else {
            self.windows
                .iter()
                .rev()
                .find(|w| {
                    w.visible
                        && w.workspace == self.active_workspace
                        && w.bounds.contains_point(px, py)
                })
                .map(|w| (w.id, w.bounds, w.flags, is_window_maximized(self, w)))
        };

        let next_chrome_btn = top_win.and_then(|(wid, bounds, flags, _)| {
            let decorated =
                (flags & (WIN_FLAG_FRAMELESS | WIN_FLAG_FULLSCREEN | WIN_FLAG_OVERLAY)) == 0;
            decorated
                .then(|| {
                    super::chrome_csd::window_hit_button(
                        bounds,
                        flags,
                        px,
                        py,
                        self.shell_config.controls_side,
                        scale,
                    )
                })
                .flatten()
                .map(|b| (wid, b))
        });

        if next_chrome_btn != self.hovered_chrome_btn {
            let old = self.hovered_chrome_btn;
            self.hovered_chrome_btn = next_chrome_btn;
            self.m92.max_hover_dwell = match next_chrome_btn {
                Some((wid, ChromeButton::Maximize))
                    if self.m92.active_overlay == ShellOverlayKind::None =>
                {
                    Some((wid, self.clock_ms, 0))
                }
                _ => None,
            };
            for wid in [old.map(|(id, _)| id), next_chrome_btn.map(|(id, _)| id)]
                .into_iter()
                .flatten()
            {
                if let Some((bounds, flags)) = self.window(wid).map(|w| (w.bounds, w.flags)) {
                    let bar = super::chrome_csd::window_header_rect(bounds, flags, scale);
                    self.mark_clamped_dirty(bar);
                }
            }
        }

        let resize_edge = if next_chrome_btn.is_some() || over_shell_bar || over_popup {
            None
        } else if let Some((_, bounds, flags, is_max)) = top_win {
            let decorated =
                (flags & (WIN_FLAG_FRAMELESS | WIN_FLAG_FULLSCREEN | WIN_FLAG_OVERLAY)) == 0;
            if decorated && !is_max {
                WindowChrome::v5_hit_resize_edge(bounds, px, py, scale)
            } else {
                None
            }
        } else {
            self.windows.iter().rev().find_map(|w| {
                let decorated =
                    (w.flags & (WIN_FLAG_FRAMELESS | WIN_FLAG_FULLSCREEN | WIN_FLAG_OVERLAY)) == 0;
                if w.visible
                    && w.workspace == self.active_workspace
                    && decorated
                    && !is_window_maximized(self, w)
                {
                    WindowChrome::v5_hit_resize_edge_with_outer(w.bounds, px, py, scale)
                } else {
                    None
                }
            })
        };

        let (next_hovered_node, client_cursor) =
            if over_shell_bar || over_popup || next_chrome_btn.is_some() || resize_edge.is_some() {
                (None, CursorShape::Arrow)
            } else if let Some((wid, bounds, flags, _)) = top_win {
                let frameless_or_csd = (flags
                    & (WIN_FLAG_FRAMELESS
                        | WIN_FLAG_FULLSCREEN
                        | WIN_FLAG_OVERLAY
                        | WIN_FLAG_UNIFIED_HEADER))
                    != 0;
                if !frameless_or_csd
                    && WindowChrome::v5_title_bar_rect(bounds, scale).contains_point(px, py)
                {
                    (None, CursorShape::Arrow)
                } else if let Some(win) = self.window(wid) {
                    let client = self.window_client_rect(win);
                    if client.contains_point(px, py) {
                        let cx = px.saturating_sub(client.x);
                        let cy = py.saturating_sub(client.y);
                        if let Some(nid) = hit_test_node(&win.tree, cx, cy)
                            && let Some(node) = win.tree.get(nid)
                        {
                            let hov = (win.active && is_hoverable_client_node(node))
                                .then_some((wid, nid));
                            (hov, semantic_cursor_for_node(node))
                        } else {
                            (None, CursorShape::Arrow)
                        }
                    } else {
                        (None, CursorShape::Arrow)
                    }
                } else {
                    (None, CursorShape::Arrow)
                }
            } else {
                (None, CursorShape::Arrow)
            };

        if next_hovered_node != self.hovered_node {
            let old = self.hovered_node;
            self.hovered_node = next_hovered_node;
            if let Some((ow, on)) = old {
                self.mark_node_dirty(ow, on);
            }
            if let Some((nw, nn)) = next_hovered_node {
                self.mark_node_dirty(nw, nn);
            }
        }

        let next_cursor = if over_popup {
            if self.hovered_context_item.is_some()
                || self.hovered_window_menu_item.is_some()
                || self.hovered_dock_menu_item.is_some()
                || self.hovered_tray_popup_btn.is_some()
            {
                CursorShape::Hand
            } else {
                CursorShape::Arrow
            }
        } else if self.hovered_dock_idx.is_some()
            || self.hovered_top_bar_item.is_some()
            || next_chrome_btn.is_some()
        {
            CursorShape::Hand
        } else if over_shell_bar {
            CursorShape::Arrow
        } else if let Some(edge) = resize_edge {
            edge.cursor_shape()
        } else {
            client_cursor
        };
        self.set_cursor_shape(next_cursor);
    }

    pub(super) fn update_pointer_pos(
        &mut self,
        px: i32,
        py: i32,
        outcomes: &mut Vec<DesktopOutcome>,
    ) {
        let moved = !self.pointer.visible || self.pointer.x != px || self.pointer.y != py;
        self.pointer.x = px;
        self.pointer.y = py;
        self.pointer.visible = true;
        if moved {
            self.cursor_only_dirty = true;
        }
        if let Some(menu) = self.context_menu {
            let next = menu.hit_item_index(px, py);
            if next != self.hovered_context_item {
                self.hovered_context_item = next;
                self.mark_shadowed_dirty(menu.rect, crate::shadow::ShadowElevation::Floating);
            }
        }
        if let Some(wmenu) = self.window_menu {
            let next = wmenu.hit_action(px, py);
            if next != self.hovered_window_menu_item {
                self.hovered_window_menu_item = next;
                self.mark_shadowed_dirty(wmenu.rect, crate::shadow::ShadowElevation::Floating);
            }
        }
        if let Some((drect, next)) = self
            .dock_menu
            .as_ref()
            .map(|m| (m.rect, m.hit_action(px, py)))
            && next != self.hovered_dock_menu_item
        {
            self.hovered_dock_menu_item = next;
            self.mark_shadowed_dirty(drect, crate::shadow::ShadowElevation::Floating);
        }
        if let Some(popup_rect) = self.active_tray_popup_rect() {
            let next = self.hit_tray_popup_btn(px, py);
            if next != self.hovered_tray_popup_btn {
                self.hovered_tray_popup_btn = next;
                self.mark_shadowed_dirty(popup_rect, crate::shadow::ShadowElevation::Floating);
            }
        }
        if self.a11y.magnifier_pct > 100 {
            self.mark_magnifier_dirty();
        }
        if self.handle_m92_pointer_move(px, py) {
            return;
        }

        if let Some((pwid, pnid)) = self.pressed_node {
            let now_inside = self.window(pwid).is_some_and(|win| {
                if !win.visible || win.workspace != self.active_workspace {
                    return false;
                }
                let Some(node) = win.tree.get(pnid) else {
                    return false;
                };
                if node.is_disabled() || node.bounds.is_empty() {
                    return false;
                }
                let client = self.window_client_rect(win);
                let abs = Rect::new(
                    client.x.saturating_add(node.bounds.x),
                    client.y.saturating_add(node.bounds.y),
                    node.bounds.w,
                    node.bounds.h,
                );
                client.contains_point(px, py) && abs.contains_point(px, py)
            });
            if now_inside != self.pressed_inside {
                self.pressed_inside = now_inside;
                self.mark_node_dirty(pwid, pnid);
            }
        }

        if self.m92.brightness_dragging {
            if let Some(sr) = self.control_center_item_rect("brightness_slider") {
                self.apply_brightness_slider_x(sr, px, outcomes);
            }
            return;
        }
        match self.drag.clone() {
            Some(DragMode::VolumeSlider { is_drawer }) => {
                let slider = if is_drawer {
                    self.quick_drawer_item_rect("vol_slider")
                } else {
                    self.control_center_item_rect("vol_slider")
                };
                if let Some(sr) = slider {
                    self.apply_volume_slider_x(sr, px, outcomes);
                }
            }
            Some(DragMode::Move {
                id,
                off_x,
                off_y,
                origin_bounds,
                start_px,
                start_py,
                started_maximized,
            }) => {
                if started_maximized {
                    if py.saturating_sub(start_py)
                        <= 12i32.saturating_mul(i32::from(self.display_scale))
                    {
                        return;
                    }
                    let scale = self.chrome_scale_pct();
                    let work = self.work_area();
                    let min_w = self.min_window_width_px();
                    let min_h = self.min_window_height_px();
                    let saved = self
                        .windows
                        .iter_mut()
                        .find(|w| w.id == id)
                        .and_then(|w| w.restore_bounds.take())
                        .unwrap_or_else(|| {
                            Rect::new(
                                work.x + dp(60, scale) as i32,
                                work.y + dp(40, scale) as i32,
                                ((work.w * 2) / 3).max(min_w),
                                ((work.h * 2) / 3).max(min_h),
                            )
                        });
                    let rel_x =
                        (start_px - origin_bounds.x).clamp(0, origin_bounds.w as i32) as i64;
                    let new_off_x = ((rel_x * saved.w as i64) / origin_bounds.w.max(1) as i64)
                        .clamp(12, saved.w.saturating_sub(12).max(12) as i64)
                        as i32;
                    let title_h = dp(WindowChrome::V5_TITLE_BAR_HEIGHT, scale) as i32;
                    let new_off_y = (start_py - origin_bounds.y).clamp(4, (title_h - 4).max(4));
                    let max_x = self.width().saturating_sub(saved.w) as i32;
                    let max_y = work.bottom().saturating_sub(40).max(work.y);
                    let new_x = px.saturating_sub(new_off_x).clamp(0, max_x.max(0));
                    let new_y = py.saturating_sub(new_off_y).clamp(work.y, max_y);
                    let restored = Rect::new(new_x, new_y, saved.w, saved.h);
                    if let Ok(actual) = self.resize_window_bounds(id, restored) {
                        self.drag = Some(DragMode::Move {
                            id,
                            off_x: new_off_x,
                            off_y: new_off_y,
                            origin_bounds: actual,
                            start_px,
                            start_py,
                            started_maximized: false,
                        });
                        self.mark_full_dirty();
                        outcomes.push(DesktopOutcome::WindowResized {
                            id,
                            w: actual.w,
                            h: actual.h,
                        });
                        outcomes.push(DesktopOutcome::WindowMoved {
                            id,
                            x: actual.x,
                            y: actual.y,
                        });
                    }
                    return;
                }
                let target_x = px.saturating_sub(off_x);
                let target_y = py.saturating_sub(off_y);
                let prev_origin = self.window(id).map(|w| (w.bounds.x, w.bounds.y));
                if self.move_window(id, target_x, target_y).is_ok()
                    && let Some((wx, wy)) = self.window(id).map(|w| (w.bounds.x, w.bounds.y))
                {
                    if prev_origin != Some((wx, wy)) {
                        self.last_titlebar_click = None;
                    }
                    outcomes.push(DesktopOutcome::WindowMoved { id, x: wx, y: wy });
                }
                self.update_top_snap_bar_drag(px, py);
                let next_preview = edge_snap_at(px, py, self.work_area(), self.chrome_scale_pct());
                if next_preview != self.snap_preview {
                    let old_preview = self.snap_preview;
                    self.snap_preview = next_preview;
                    if let Some(old_s) = old_preview {
                        self.mark_clamped_dirty(self.snap_bounds(old_s));
                    }
                    if let Some(new_s) = next_preview {
                        self.mark_clamped_dirty(self.snap_bounds(new_s));
                    }
                }
            }
            Some(DragMode::Resize {
                id,
                edge,
                start_px,
                start_py,
                start_bounds,
                last_resize_emit_ms,
                last_resize_emit_size,
            }) => {
                let Some(old_bounds) = self.window(id).map(|w| w.bounds) else {
                    return;
                };
                let dx = px.saturating_sub(start_px);
                let dy = py.saturating_sub(start_py);
                let work = self.work_area();
                let new_bounds = compute_edge_resize_bounds(
                    start_bounds,
                    edge,
                    dx,
                    dy,
                    self.width(),
                    work,
                    (self.min_window_width_px(), self.min_window_height_px()),
                );
                self.apply_paired_edge_resize(id, edge, old_bounds, new_bounds, outcomes);
                if let Some(actual) = self.window(id).map(|w| w.bounds) {
                    let (lw, lh) = last_resize_emit_size;
                    let dt = self.clock_ms.saturating_sub(last_resize_emit_ms);
                    let zero_clock_test = self.clock_ms == 0 && last_resize_emit_ms == 0;
                    if (actual.w != lw || actual.h != lh) && (dt >= 33 || zero_clock_test) {
                        outcomes.push(DesktopOutcome::WindowResized {
                            id,
                            w: actual.w,
                            h: actual.h,
                        });
                        for &pid in &self.paired_resize_partners {
                            if let Some(pb) = self.window(pid).map(|w| w.bounds) {
                                outcomes.push(DesktopOutcome::WindowResized {
                                    id: pid,
                                    w: pb.w,
                                    h: pb.h,
                                });
                            }
                        }
                        if let Some(DragMode::Resize {
                            last_resize_emit_ms: ref mut em_ms,
                            last_resize_emit_size: ref mut em_sz,
                            ..
                        }) = self.drag
                        {
                            *em_ms = self.clock_ms;
                            *em_sz = (actual.w, actual.h);
                        }
                    }
                }
            }
            Some(DragMode::CanvasSelect {
                id,
                node_id,
                start_cx,
                start_cy,
                last_cx,
                last_cy,
                dragged,
            }) => {
                if let Some(win) = self.window(id) {
                    let client = self.window_client_rect(win);
                    let cx = px.saturating_sub(client.x).clamp(0, client.w as i32);
                    let cy = py.saturating_sub(client.y).clamp(0, client.h as i32);
                    let step = 2i32.saturating_mul(i32::from(self.display_scale));
                    let click_tol = 6i32.saturating_mul(i32::from(self.display_scale));
                    if (cx - last_cx).abs() >= step || (cy - last_cy).abs() >= step {
                        let now_dragged = dragged
                            || (cx - start_cx).abs() > click_tol
                            || (cy - start_cy).abs() > click_tol;
                        self.drag = Some(DragMode::CanvasSelect {
                            id,
                            node_id,
                            start_cx,
                            start_cy,
                            last_cx: cx,
                            last_cy: cy,
                            dragged: now_dragged,
                        });
                        outcomes.push(DesktopOutcome::Action(ActionEvent {
                            window_id: id,
                            node_id,
                            action: String::from("drag"),
                            arg: format!("{cx},{cy}"),
                        }));
                    }
                }
            }
            Some(DragMode::FileDrop {
                source_win,
                path,
                start_px,
                start_py,
                active,
            }) => {
                let drag_thresh = 8i32.saturating_mul(i32::from(self.display_scale));
                let now_active = active
                    || (px - start_px).abs() >= drag_thresh
                    || (py - start_py).abs() >= drag_thresh;
                if now_active {
                    if !active {
                        self.pressed_node = None;
                        self.pressed_inside = false;
                    }
                    self.drag = Some(DragMode::FileDrop {
                        source_win,
                        path,
                        start_px,
                        start_py,
                        active: true,
                    });
                    self.mark_full_dirty();
                }
            }
            None => {
                self.update_hover_states(px, py);
            }
        }
    }

    /// Cancels an in-progress window move, window resize, or file drag on `Esc`, restoring
    /// the original window bounds and clearing any active snap preview / top snap bar.
    pub(super) fn cancel_active_drag(&mut self, outcomes: &mut Vec<DesktopOutcome>) -> bool {
        let Some(drag) = self.drag.take() else {
            return false;
        };
        match drag {
            DragMode::Move {
                id, origin_bounds, ..
            } => {
                if let Some(old_s) = self.snap_preview.take() {
                    self.mark_clamped_dirty(self.snap_bounds(old_s));
                }
                if self.m92.top_snap_bar_active || self.m92.top_snap_bar_hover.is_some() {
                    let bar_rect = self.top_snap_bar_shadow_bounds();
                    self.m92.top_snap_bar_active = false;
                    self.m92.top_snap_bar_hover = None;
                    if let Some(r) = bar_rect {
                        self.mark_clamped_dirty(r);
                    }
                }
                let prev_size = self.window(id).map(|w| (w.bounds.w, w.bounds.h));
                if let Ok(actual) = self.resize_window_bounds(id, origin_bounds) {
                    outcomes.push(DesktopOutcome::WindowMoved {
                        id,
                        x: actual.x,
                        y: actual.y,
                    });
                    if prev_size != Some((actual.w, actual.h)) {
                        self.emit_window_resize_outcomes(id, actual, outcomes);
                    }
                }
                true
            }
            DragMode::Resize {
                id, start_bounds, ..
            } => {
                self.paired_resize_partners.clear();
                let prev_origin = self.window(id).map(|w| (w.bounds.x, w.bounds.y));
                if let Ok(actual) = self.resize_window_bounds(id, start_bounds) {
                    if let Some(flags) = self.window(id).map(|w| w.flags) {
                        self.mark_window_dirty(actual, flags);
                    }
                    if prev_origin != Some((actual.x, actual.y)) {
                        outcomes.push(DesktopOutcome::WindowMoved {
                            id,
                            x: actual.x,
                            y: actual.y,
                        });
                    }
                    self.emit_window_resize_outcomes(id, actual, outcomes);
                }
                true
            }
            DragMode::FileDrop { active, .. } => {
                if active {
                    self.mark_full_dirty();
                }
                true
            }
            other => {
                self.drag = Some(other);
                false
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_client_click_streak(
        &mut self,
        win_id: WindowId,
        node_id: NodeId,
        px: i32,
        py: i32,
        cx: i32,
        cy: i32,
        outcomes: &mut Vec<DesktopOutcome>,
    ) {
        let now = self.clock_ms;
        let tol = 6i32.saturating_mul(i32::from(self.display_scale));
        let streak = self
            .last_client_click
            .and_then(|(lw, ln, lms, lx, ly, cnt)| {
                (lw == win_id
                    && ln == node_id
                    && now.saturating_sub(lms) <= 400
                    && (px - lx).abs() <= tol
                    && (py - ly).abs() <= tol)
                    .then_some(cnt)
            });
        match streak {
            Some(1) => {
                self.last_client_click = Some((win_id, node_id, now, px, py, 2));
                outcomes.push(DesktopOutcome::Action(ActionEvent {
                    window_id: win_id,
                    node_id,
                    action: String::from("double_click"),
                    arg: format!("{cx},{cy}"),
                }));
            }
            Some(2) => {
                self.last_client_click = None;
                outcomes.push(DesktopOutcome::Action(ActionEvent {
                    window_id: win_id,
                    node_id,
                    action: String::from("triple_click"),
                    arg: format!("{cx},{cy}"),
                }));
            }
            _ => {
                self.last_client_click = Some((win_id, node_id, now, px, py, 1));
            }
        }
    }
}
