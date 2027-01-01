// SPDX-License-Identifier: Apache-2.0
//! Hardware input dispatch, pointer hit-testing, drag/resize, and taskbar interaction.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::icons::CursorShape;
use crate::input::{ABS_MAX, InputEvent, InputOrigin, MouseButton};
use crate::semantic::{NodeId, Role, SemanticNode, SemanticTree};

use super::shell_bar::{
    dock_launcher_id_to_index, dock_pinned_id, full_taskbar_clock_rect, full_taskbar_overview_rect,
    full_taskbar_search_rect, is_window_maximized, pinned_index_for_window, unpinned_tile_rects,
};
use super::shell_theme::ShellLayoutMode;
use super::*;

impl Desktop {
    /// Processes a normalized pointer or keyboard [`InputEvent`], updating focus, window drag,
    /// resize, taskbar interaction, and active window actions.
    /// close/taskbar chrome, semantic controls, and dirty damage, and returns all emitted outcomes.
    pub fn handle_input(&mut self, event: InputEvent) -> Vec<DesktopOutcome> {
        if matches!(event, InputEvent::PointerButton { pressed: true, .. })
            && core::mem::take(&mut self.focus_visible)
            && let Some(bounds) = self
                .active_window_id()
                .and_then(|id| self.window(id))
                .map(|w| w.bounds)
        {
            self.mark_clamped_dirty(bounds);
        }
        if self.has_trusted_prompt() {
            self.handle_trusted_prompt_input(event, InputOrigin::Hardware);
            return Vec::new();
        }
        if self.has_hung_app_prompt() {
            let mut outcomes = Vec::new();
            self.handle_hung_app_input(event, &mut outcomes);
            return outcomes;
        }
        let mut outcomes = Vec::new();
        match event {
            InputEvent::PointerMoveAbs { x_norm, y_norm } => {
                let max_x = self.surface.width().saturating_sub(1);
                let max_y = self.surface.height().saturating_sub(1);
                let norm_x = u64::from(x_norm.min(ABS_MAX));
                let norm_y = u64::from(y_norm.min(ABS_MAX));
                let px = ((norm_x * u64::from(max_x)) / u64::from(ABS_MAX)) as i32;
                let py = ((norm_y * u64::from(max_y)) / u64::from(ABS_MAX)) as i32;
                self.update_pointer_pos(px, py, &mut outcomes);
            }
            InputEvent::PointerMoveRel { dx, dy } => {
                let max_x = self.surface.width().saturating_sub(1) as i32;
                let max_y = self.surface.height().saturating_sub(1) as i32;
                let ds = i32::from(self.display_scale);
                let px = self
                    .pointer
                    .x
                    .saturating_add(dx.saturating_mul(ds))
                    .clamp(0, max_x);
                let py = self
                    .pointer
                    .y
                    .saturating_add(dy.saturating_mul(ds))
                    .clamp(0, max_y);
                self.update_pointer_pos(px, py, &mut outcomes);
            }
            InputEvent::PointerScroll { delta } => {
                self.handle_scroll_event("scroll", delta, &mut outcomes);
            }
            InputEvent::PointerScrollH { delta } => {
                self.handle_scroll_event("scroll_h", delta, &mut outcomes);
            }
            InputEvent::PointerButton {
                button: MouseButton::Left,
                pressed: true,
            } => {
                self.pointer.left_down = true;
                self.pointer.visible = true;
                self.super_tap_clean = false;
                self.m92.max_hover_dwell = None;
                if let Some((pwid, pnid)) = self.pressed_node.take() {
                    self.mark_node_dirty(pwid, pnid);
                }
                self.pressed_inside = false;
                self.mark_cursor_dirty();
                let (px, py) = (self.pointer.x, self.pointer.y);

                // 0. Handle or dismiss active desktop right-click context menu, window menu, & dock menu first.
                if let Some(menu) = self.context_menu.take() {
                    self.hovered_context_item = None;
                    self.mark_shadowed_dirty(menu.rect, crate::shadow::ShadowElevation::Floating);
                    if let Some(action_id) = menu.hit_item(px, py) {
                        self.last_titlebar_click = None;
                        outcomes.push(DesktopOutcome::LaunchRequested(String::from(action_id)));
                        return outcomes;
                    }
                }
                if self.handle_window_menu_click(px, py, &mut outcomes)
                    || self.handle_dock_menu_click(px, py, &mut outcomes)
                {
                    self.last_titlebar_click = None;
                    return outcomes;
                }

                // 0b. Handle clicks inside an open taskbar Volume or Calendar popup.
                if let Some(popup) = self.tray_popup {
                    if let Some(popup_rect) = self.active_tray_popup_rect()
                        && popup_rect.contains_point(px, py)
                    {
                        if popup == TrayPopup::Volume {
                            for btn_id in ["vol_down", "vol_mute", "vol_up"] {
                                if let Some(br) = self.volume_popup_button_rect(btn_id)
                                    && br.contains_point(px, py)
                                {
                                    match btn_id {
                                        "vol_down" => {
                                            self.volume_pct = self.volume_pct.saturating_sub(10);
                                            if self.volume_pct > 0 {
                                                self.last_unmuted_volume = self.volume_pct;
                                            }
                                        }
                                        "vol_up" => {
                                            self.volume_pct =
                                                self.volume_pct.saturating_add(10).min(100);
                                            self.last_unmuted_volume = self.volume_pct;
                                        }
                                        _ => {
                                            if self.volume_pct == 0 {
                                                self.volume_pct = self.last_unmuted_volume.max(50);
                                            } else {
                                                self.last_unmuted_volume = self.volume_pct;
                                                self.volume_pct = 0;
                                            }
                                        }
                                    }
                                    self.mark_shadowed_dirty(
                                        popup_rect,
                                        crate::shadow::ShadowElevation::Floating,
                                    );
                                    self.mark_shell_bars_dirty();
                                    outcomes.push(DesktopOutcome::LaunchRequested(String::from(
                                        btn_id,
                                    )));
                                    return outcomes;
                                }
                            }
                        } else if popup == TrayPopup::Calendar {
                            let _ = self.handle_calendar_popup_click(px, py);
                        }
                        return outcomes;
                    }
                    // Dismiss popup when clicking outside (unless toggling the same tray anchor below).
                    let clicked_vol_anchor = self
                        .tray_icon_rect(2)
                        .is_some_and(|r| r.contains_point(px, py));
                    let clicked_cal_anchor =
                        self.clock_rect().is_some_and(|r| r.contains_point(px, py));
                    if !clicked_vol_anchor && !clicked_cal_anchor {
                        self.dismiss_tray_popup();
                    }
                }

                // 1. Check active floating M92 popover internals, then Top Bar, then Dock (for
                //    both FullTaskbar and FloatingDock BEFORE M92 outside-dismiss so 1-click works
                //    over open popovers, while Mission Control still handles card clicks first).
                let mission_control = self.m92.active_overlay == ShellOverlayKind::MissionControl;
                if self.handle_m92_popover_inner_click(px, py, &mut outcomes)
                    || self.handle_top_bar_click(px, py, &mut outcomes)
                    || ((self.shell_config.layout_mode == ShellLayoutMode::FullTaskbar
                        || !mission_control)
                        && self.handle_dock_click(px, py, &mut outcomes))
                    || self.handle_m92_pointer_down(px, py, &mut outcomes)
                    || (mission_control
                        && self.shell_config.layout_mode == ShellLayoutMode::FloatingDock
                        && self.handle_dock_click(px, py, &mut outcomes))
                {
                    self.last_titlebar_click = None;
                    return outcomes;
                }

                // 1b. Click-to-dismiss visible floating notification toasts (rendered below M92
                //     overlays and above normal windows; notification remains in drawer inbox).
                if !self.notifications.is_empty() {
                    let hit_notif = (0..self.notifications.len()).find_map(|idx| {
                        self.notification_rect_at(idx)
                            .filter(|r| r.contains_point(px, py))
                            .map(|_| self.notifications[idx].id)
                    });
                    if let Some(nid) = hit_notif {
                        self.dismiss_notification(nid);
                        return outcomes;
                    }
                }

                // 2. Hit-test visible windows top-to-bottom.
                let scale = self.chrome_scale_pct();
                let side = self.shell_config.controls_side;
                let hit = self
                    .windows
                    .iter()
                    .rev()
                    .find(|w| {
                        w.visible
                            && w.workspace == self.active_workspace
                            && w.bounds.contains_point(px, py)
                    })
                    .map(|w| {
                        (
                            w.id,
                            w.bounds,
                            w.flags,
                            self.window_client_rect(w),
                            is_window_maximized(self, w),
                        )
                    });

                if let Some((win_id, win_bounds, win_flags, win_client, is_max)) = hit {
                    let frameless = (win_flags
                        & (WIN_FLAG_FRAMELESS | WIN_FLAG_FULLSCREEN | WIN_FLAG_OVERLAY))
                        != 0;
                    let is_csd = super::chrome_csd::is_unified_header(win_flags);
                    let in_header_drag = if is_csd {
                        super::chrome_csd::csd_header_rect(win_bounds, scale).contains_point(px, py)
                            && self.window(win_id).is_some_and(|w| {
                                !super::chrome_csd::csd_hits_interactive_node(w, win_client, px, py)
                            })
                    } else {
                        WindowChrome::v5_title_bar_rect(win_bounds, scale).contains_point(px, py)
                    };
                    if !frameless
                        && let Some(btn) = super::chrome_csd::window_hit_button(
                            win_bounds, win_flags, px, py, side, scale,
                        )
                    {
                        self.last_titlebar_click = None;
                        match btn {
                            ChromeButton::Close => {
                                self.request_user_close(win_id, &mut outcomes);
                            }
                            ChromeButton::Maximize => {
                                if self.active_window_id() != Some(win_id)
                                    && self.activate_window(win_id).is_ok()
                                {
                                    outcomes.push(DesktopOutcome::WindowActivated(win_id));
                                }
                                if let Ok(bounds) = self.toggle_maximize_window(win_id) {
                                    self.emit_window_resize_outcomes(win_id, bounds, &mut outcomes);
                                }
                            }
                            ChromeButton::Minimize => {
                                let _ = self.minimize_window(win_id);
                            }
                        }
                    } else if !frameless
                        && !is_max
                        && let Some(edge) =
                            WindowChrome::v5_hit_resize_edge(win_bounds, px, py, scale)
                    {
                        self.last_titlebar_click = None;
                        if self.activate_window(win_id).is_ok() {
                            self.paired_resize_partners.clear();
                            self.drag = Some(DragMode::Resize {
                                id: win_id,
                                edge,
                                start_px: px,
                                start_py: py,
                                start_bounds: win_bounds,
                                last_resize_emit_ms: self.clock_ms,
                                last_resize_emit_size: (win_bounds.w, win_bounds.h),
                            });
                            self.mark_window_dirty(win_bounds, win_flags);
                            self.set_cursor_shape(edge.cursor_shape());
                            outcomes.push(DesktopOutcome::WindowActivated(win_id));
                        }
                    } else if !frameless && in_header_drag {
                        let now = self.clock_ms;
                        let tol = 6i32.saturating_mul(i32::from(self.display_scale));
                        let is_double_click = self.last_titlebar_click.is_some_and(
                            |(prev_id, prev_ms, prev_x, prev_y)| {
                                prev_id == win_id
                                    && now.saturating_sub(prev_ms) <= 400
                                    && (px - prev_x).abs() <= tol
                                    && (py - prev_y).abs() <= tol
                            },
                        );
                        if is_double_click {
                            self.last_titlebar_click = None;
                            if self.active_window_id() != Some(win_id)
                                && self.activate_window(win_id).is_ok()
                            {
                                outcomes.push(DesktopOutcome::WindowActivated(win_id));
                            }
                            if let Ok(bounds) = self.toggle_maximize_window(win_id) {
                                self.emit_window_resize_outcomes(win_id, bounds, &mut outcomes);
                            }
                        } else {
                            self.last_titlebar_click = Some((win_id, now, px, py));
                            if self.activate_window(win_id).is_ok() {
                                self.drag = Some(DragMode::Move {
                                    id: win_id,
                                    off_x: px.saturating_sub(win_bounds.x),
                                    off_y: py.saturating_sub(win_bounds.y),
                                    origin_bounds: win_bounds,
                                    start_px: px,
                                    start_py: py,
                                    started_maximized: is_max,
                                });
                                outcomes.push(DesktopOutcome::WindowActivated(win_id));
                            }
                        }
                    } else {
                        self.last_titlebar_click = None;
                        let was_active = self.active_window_id() == Some(win_id);
                        if self.activate_window(win_id).is_ok() && !was_active {
                            outcomes.push(DesktopOutcome::WindowActivated(win_id));
                        }
                        if win_client.contains_point(px, py) {
                            let cx = px.saturating_sub(win_client.x);
                            let cy = py.saturating_sub(win_client.y);
                            let hit_node = self
                                .window(win_id)
                                .and_then(|w| hit_test_node(&w.tree, cx, cy));
                            let hit_info = hit_node.and_then(|nid| {
                                self.window(win_id).and_then(|w| w.tree.get(nid)).map(|n| {
                                    let interactive = is_interactive_client_node(n);
                                    let draggable = n.actions.iter().any(|a| a == "drag");
                                    let file_path = if n.actions.iter().any(|a| a == "drag_file")
                                        && !n.href.is_empty()
                                    {
                                        Some(n.href.clone())
                                    } else {
                                        None
                                    };
                                    (nid, interactive, draggable, n.role, file_path)
                                })
                            });

                            if let Some((node_id, true, is_draggable, role, drag_file_path)) =
                                hit_info
                            {
                                let prev_focused =
                                    self.window(win_id).and_then(|w| w.tree.focused_node());
                                let mut focus_updated = false;
                                if let Some(win) = self.windows.iter_mut().find(|w| w.id == win_id)
                                    && win.tree.set_focus(node_id)
                                {
                                    focus_updated = true;
                                }
                                let focus_changed = focus_updated && prev_focused != Some(node_id);
                                if focus_changed {
                                    if let Some(old_fid) = prev_focused {
                                        self.mark_node_dirty(win_id, old_fid);
                                    }
                                    self.sync_caret_to_end(win_id, node_id);
                                    self.mark_node_dirty(win_id, node_id);
                                } else if role == Role::TextInput {
                                    self.text_select_all = false;
                                    self.caret_blink_epoch_ms = self.clock_ms;
                                    if !self
                                        .text_caret
                                        .is_some_and(|(cw, cn, _)| cw == win_id && cn == node_id)
                                    {
                                        self.sync_caret_to_end(win_id, node_id);
                                    }
                                    self.mark_node_dirty(win_id, node_id);
                                }

                                if is_draggable {
                                    if focus_changed && role != Role::Document {
                                        outcomes.push(DesktopOutcome::Action(ActionEvent {
                                            window_id: win_id,
                                            node_id,
                                            action: String::from("focus"),
                                            arg: String::new(),
                                        }));
                                    }
                                    let click_arg = if self.modifiers.shift {
                                        format!("{cx},{cy},shift")
                                    } else {
                                        format!("{cx},{cy}")
                                    };
                                    self.drag = Some(DragMode::CanvasSelect {
                                        id: win_id,
                                        node_id,
                                        start_cx: cx,
                                        start_cy: cy,
                                        last_cx: cx,
                                        last_cy: cy,
                                        dragged: false,
                                    });
                                    outcomes.push(DesktopOutcome::Action(ActionEvent {
                                        window_id: win_id,
                                        node_id,
                                        action: String::from("click"),
                                        arg: click_arg,
                                    }));
                                } else {
                                    if focus_changed {
                                        outcomes.push(DesktopOutcome::Action(ActionEvent {
                                            window_id: win_id,
                                            node_id,
                                            action: String::from("focus"),
                                            arg: String::new(),
                                        }));
                                    }
                                    self.pressed_node = Some((win_id, node_id));
                                    self.pressed_inside = true;
                                    self.mark_node_dirty(win_id, node_id);
                                    if let Some(path) = drag_file_path {
                                        self.drag = Some(DragMode::FileDrop {
                                            source_win: win_id,
                                            path,
                                            start_px: px,
                                            start_py: py,
                                            active: false,
                                        });
                                    }
                                }
                            } else {
                                // Empty-space click inside client: clear focused node if any and
                                // notify the app via `focus_changed("0")`.
                                let cleared = self
                                    .windows
                                    .iter_mut()
                                    .find(|w| w.id == win_id)
                                    .and_then(|w| w.tree.clear_focus());
                                if let Some(old_fid) = cleared {
                                    if self.text_caret.is_some_and(|(w, _, _)| w == win_id) {
                                        self.text_caret = None;
                                        self.text_select_all = false;
                                    }
                                    self.mark_node_dirty(win_id, old_fid);
                                    outcomes.push(DesktopOutcome::Action(ActionEvent {
                                        window_id: win_id,
                                        node_id: 0,
                                        action: String::from("focus_changed"),
                                        arg: String::from("0"),
                                    }));
                                }
                            }
                        }
                    }
                } else {
                    self.last_titlebar_click = None;
                    // Check outer resize apron (3dp outside window bounds) on visible floating windows.
                    let outer_hit = self.windows.iter().rev().find_map(|w| {
                        let decorated = (w.flags
                            & (WIN_FLAG_FRAMELESS | WIN_FLAG_FULLSCREEN | WIN_FLAG_OVERLAY))
                            == 0;
                        if w.visible
                            && w.workspace == self.active_workspace
                            && decorated
                            && !is_window_maximized(self, w)
                        {
                            WindowChrome::v5_hit_resize_edge_with_outer(w.bounds, px, py, scale)
                                .map(|edge| (w.id, w.bounds, w.flags, edge))
                        } else {
                            None
                        }
                    });
                    if let Some((win_id, win_bounds, win_flags, edge)) = outer_hit {
                        if self.activate_window(win_id).is_ok() {
                            self.paired_resize_partners.clear();
                            self.drag = Some(DragMode::Resize {
                                id: win_id,
                                edge,
                                start_px: px,
                                start_py: py,
                                start_bounds: win_bounds,
                                last_resize_emit_ms: self.clock_ms,
                                last_resize_emit_size: (win_bounds.w, win_bounds.h),
                            });
                            self.mark_window_dirty(win_bounds, win_flags);
                            self.set_cursor_shape(edge.cursor_shape());
                            outcomes.push(DesktopOutcome::WindowActivated(win_id));
                        }
                    } else if let Some(aid) = self.active_window_id()
                        && self
                            .window(aid)
                            .is_some_and(|w| (w.flags & WIN_FLAG_OVERLAY) != 0)
                    {
                        // Clicking empty desktop wallpaper blurs active floating overlays (e.g. Spotlight).
                        if let Some(pos) = self.windows.iter().position(|w| w.id == aid) {
                            let b = self.windows[pos].bounds;
                            let f = self.windows[pos].flags;
                            self.windows[pos].active = false;
                            self.clear_interaction_for_window(aid);
                            self.mark_window_dirty(b, f);
                        }
                    }
                }
            }
            InputEvent::PointerButton {
                button: MouseButton::Left,
                pressed: false,
            } => {
                self.handle_left_button_up(&mut outcomes);
            }
            InputEvent::PointerButton {
                button: MouseButton::Right,
                pressed: true,
            } => {
                self.pointer.visible = true;
                self.super_tap_clean = false;
                self.m92.max_hover_dwell = None;
                if let Some((pwid, pnid)) = self.pressed_node.take() {
                    self.mark_node_dirty(pwid, pnid);
                }
                self.pressed_inside = false;
                self.mark_cursor_dirty();
                let (px, py) = (self.pointer.x, self.pointer.y);

                if let Some(prev) = self.context_menu.take() {
                    self.hovered_context_item = None;
                    self.mark_shadowed_dirty(prev.rect, crate::shadow::ShadowElevation::Floating);
                }
                self.dismiss_window_menu();
                self.dismiss_dock_menu();
                self.last_titlebar_click = None;
                self.dismiss_tray_popup();
                if self.m92.active_overlay != ShellOverlayKind::None {
                    self.set_shell_overlay(ShellOverlayKind::None);
                }
                if self
                    .top_bar_rect()
                    .is_some_and(|r| r.contains_point(px, py))
                {
                    return outcomes;
                }
                if self.dock_rect().is_some_and(|r| r.contains_point(px, py)) {
                    self.handle_dock_right_click(px, py);
                    return outcomes;
                }
                let scale = self.chrome_scale_pct();
                let side = self.shell_config.controls_side;
                let hit = self
                    .windows
                    .iter()
                    .rev()
                    .find(|w| {
                        w.visible
                            && w.workspace == self.active_workspace
                            && w.bounds.contains_point(px, py)
                    })
                    .map(|w| (w.id, w.bounds, w.flags, self.window_client_rect(w)));
                if let Some((win_id, win_bounds, win_flags, client)) = hit {
                    let was_active = self.active_window_id() == Some(win_id);
                    if self.activate_window(win_id).is_ok() && !was_active {
                        outcomes.push(DesktopOutcome::WindowActivated(win_id));
                    }
                    let frameless = (win_flags
                        & (WIN_FLAG_FRAMELESS | WIN_FLAG_FULLSCREEN | WIN_FLAG_OVERLAY))
                        != 0;
                    if !frameless
                        && super::chrome_csd::window_hit_button(
                            win_bounds, win_flags, px, py, side, scale,
                        ) == Some(ChromeButton::Maximize)
                    {
                        let anchor = super::chrome_csd::window_button_rects(
                            win_bounds, win_flags, side, scale,
                        )
                        .into_iter()
                        .find(|&(b, _)| b == ChromeButton::Maximize)
                        .map(|(_, r)| r);
                        self.open_snap_picker(win_id, anchor);
                        return outcomes;
                    }
                    let in_header_menu = if super::chrome_csd::is_unified_header(win_flags) {
                        super::chrome_csd::csd_header_rect(win_bounds, scale).contains_point(px, py)
                            && self.window(win_id).is_some_and(|w| {
                                !super::chrome_csd::csd_hits_interactive_node(w, client, px, py)
                            })
                    } else {
                        WindowChrome::v5_title_bar_rect(win_bounds, scale).contains_point(px, py)
                    };
                    if !frameless && in_header_menu {
                        self.open_window_menu(win_id, px, py);
                        return outcomes;
                    }
                    if client.contains_point(px, py) {
                        let cx = px.saturating_sub(client.x);
                        let cy = py.saturating_sub(client.y);
                        let node_id = self
                            .window(win_id)
                            .and_then(|w| hit_test_node(&w.tree, cx, cy))
                            .unwrap_or(0);
                        outcomes.push(DesktopOutcome::Action(ActionEvent {
                            window_id: win_id,
                            node_id,
                            action: String::from("context_menu"),
                            arg: format!("{cx},{cy}"),
                        }));
                    }
                } else {
                    let menu =
                        DesktopContextMenu::at(px, py, self.work_area(), self.chrome_scale_pct());
                    self.hovered_context_item = menu.hit_item_index(px, py);
                    self.mark_shadowed_dirty(menu.rect, crate::shadow::ShadowElevation::Floating);
                    self.context_menu = Some(menu);
                }
            }
            InputEvent::PointerButton { pressed, .. } => {
                if pressed {
                    self.pointer.visible = true;
                    self.mark_cursor_dirty();
                }
            }
            InputEvent::Key { code, pressed } => {
                self.handle_key_event(code, pressed, &mut outcomes);
            }
        }
        outcomes
    }

    fn toggle_tray_popup(&mut self, popup: TrayPopup) {
        if self.tray_popup == Some(popup) {
            self.dismiss_tray_popup();
            return;
        }
        self.dismiss_tray_popup();
        self.tray_popup = Some(popup);
        self.hovered_tray_popup_btn = self.hit_tray_popup_btn(self.pointer.x, self.pointer.y);
        if popup == TrayPopup::Calendar {
            self.m92.notif_scroll_offset = 0;
            if let Some((from_r, to_r)) =
                self.start_popover_spring(super::PopoverSpringKind::NotificationCenter)
            {
                self.mark_shadowed_dirty(
                    from_r.union(to_r),
                    crate::shadow::ShadowElevation::Floating,
                );
            }
        } else if let Some(pr) = self.active_tray_popup_rect() {
            self.mark_shadowed_dirty(pr, crate::shadow::ShadowElevation::Floating);
        }
        self.mark_shell_bars_dirty();
    }

    pub(super) fn trigger_pinned_app(
        &mut self,
        idx: usize,
        launch_id: &str,
        toggle_active_minimize: bool,
        outcomes: &mut Vec<DesktopOutcome>,
    ) {
        let matches: Vec<(WindowId, u8, bool, bool)> = self
            .windows
            .iter()
            .filter(|w| {
                (w.flags & WIN_FLAG_FULLSCREEN) == 0
                    && (idx == 0 || (w.flags & WIN_FLAG_OVERLAY) == 0)
                    && pinned_index_for_window(&w.title) == Some(idx)
            })
            .map(|w| (w.id, w.workspace, w.visible, w.active))
            .collect();

        if matches.is_empty() {
            outcomes.push(DesktopOutcome::LaunchRequested(String::from(launch_id)));
            return;
        }

        // Spotlight / Apps launcher (idx == 0): toggle close if already visible on active workspace.
        if idx == 0 {
            if let Some(&(wid, _, _, _)) = matches
                .iter()
                .rev()
                .find(|&&(_, ws, vis, _)| ws == self.active_workspace && vis)
            {
                if self.close_window(wid).is_ok() {
                    outcomes.push(DesktopOutcome::Action(ActionEvent {
                        window_id: wid,
                        node_id: 0,
                        action: String::from("close"),
                        arg: String::new(),
                    }));
                    outcomes.push(DesktopOutcome::WindowClosed(wid));
                }
            } else if let Some(&(wid, _, _, _)) = matches.last()
                && self.activate_window(wid).is_ok()
            {
                outcomes.push(DesktopOutcome::WindowActivated(wid));
            }
            return;
        }

        let on_ws: Vec<(WindowId, bool, bool)> = matches
            .iter()
            .filter(|&&(_, ws, _, _)| ws == self.active_workspace)
            .map(|&(id, _, vis, act)| (id, vis, act))
            .collect();

        if !on_ws.is_empty() {
            if let Some(&(active_id, _, _)) = on_ws.iter().find(|&&(_, vis, act)| vis && act) {
                if on_ws.len() > 1 {
                    // Cycle to the oldest non-active instance of this app on the active workspace.
                    if let Some(&(next_id, _, _)) =
                        on_ws.iter().find(|&&(id, _, _)| id != active_id)
                        && self.activate_window(next_id).is_ok()
                    {
                        outcomes.push(DesktopOutcome::WindowActivated(next_id));
                    }
                } else if toggle_active_minimize {
                    let _ = self.minimize_window(active_id);
                } else {
                    outcomes.push(DesktopOutcome::WindowActivated(active_id));
                }
                return;
            }
            // App is open on the current workspace (background or minimized): raise/restore it.
            let target = on_ws
                .iter()
                .rev()
                .find(|&&(_, vis, _)| vis)
                .or_else(|| on_ws.last())
                .map(|&(id, _, _)| id);
            if let Some(wid) = target
                && self.activate_window(wid).is_ok()
            {
                outcomes.push(DesktopOutcome::WindowActivated(wid));
            }
            return;
        }

        // App is open on another workspace: switch workspace and raise/restore it.
        if let Some(&(wid, _, _, _)) = matches.last()
            && self.activate_window(wid).is_ok()
        {
            outcomes.push(DesktopOutcome::WindowActivated(wid));
        }
    }

    fn dispatch_tray_icon_click(&mut self, idx: usize, outcomes: &mut Vec<DesktopOutcome>) {
        match idx {
            0 => {
                self.dismiss_tray_popup();
                self.set_shell_overlay(ShellOverlayKind::None);
                if let Some(pin_idx) = dock_launcher_id_to_index("guard") {
                    self.trigger_pinned_app(pin_idx, "approvals", false, outcomes);
                } else {
                    outcomes.push(DesktopOutcome::LaunchRequested(String::from("approvals")));
                }
            }
            1 => {
                self.dismiss_tray_popup();
                self.set_shell_overlay(ShellOverlayKind::None);
                let prev_len = outcomes.len();
                if let Some(pin_idx) = dock_launcher_id_to_index("settings") {
                    self.trigger_pinned_app(pin_idx, "settings:wifi", false, outcomes);
                    if let Some(wid) = outcomes[prev_len..].iter().find_map(|o| match *o {
                        DesktopOutcome::WindowActivated(id) => Some(id),
                        _ => None,
                    }) && self
                        .window(wid)
                        .is_some_and(|w| w.tree.nodes.iter().any(|n| n.id == 70))
                    {
                        outcomes.push(DesktopOutcome::Action(ActionEvent {
                            window_id: wid,
                            node_id: 70,
                            action: String::from("click"),
                            arg: String::new(),
                        }));
                    }
                } else {
                    outcomes.push(DesktopOutcome::LaunchRequested(String::from(
                        "settings:wifi",
                    )));
                }
            }
            3 => {
                self.dismiss_tray_popup();
                self.set_shell_overlay(ShellOverlayKind::None);
                if let Some(pin_idx) = dock_launcher_id_to_index("settings") {
                    self.trigger_pinned_app(pin_idx, "settings", false, outcomes);
                } else {
                    outcomes.push(DesktopOutcome::LaunchRequested(String::from("settings")));
                }
            }
            2 => {
                self.set_shell_overlay(ShellOverlayKind::None);
                self.toggle_tray_popup(TrayPopup::Volume);
            }
            4 => self.toggle_shell_overlay(ShellOverlayKind::ControlCenter),
            5 => self.toggle_shell_overlay(ShellOverlayKind::QuickAccessDrawer),
            _ => {}
        }
    }

    fn handle_ws_and_tray_click(
        &mut self,
        px: i32,
        py: i32,
        clock: Option<Rect>,
        outcomes: &mut Vec<DesktopOutcome>,
    ) -> bool {
        for ws in 0..WORKSPACE_COUNT as usize {
            if self
                .workspace_dot_rect(ws)
                .is_some_and(|r| r.contains_point(px, py))
            {
                self.dismiss_tray_popup();
                if self.switch_workspace(ws as u8)
                    && let Some(aid) = self.active_window_id()
                {
                    outcomes.push(DesktopOutcome::WindowActivated(aid));
                }
                return true;
            }
        }
        if clock.is_some_and(|r| r.contains_point(px, py)) {
            self.toggle_tray_popup(TrayPopup::Calendar);
            return true;
        }
        for idx in 0..6 {
            if self
                .tray_icon_rect(idx)
                .is_some_and(|r| r.contains_point(px, py))
            {
                self.dispatch_tray_icon_click(idx, outcomes);
                return true;
            }
        }
        false
    }

    fn handle_top_bar_click(
        &mut self,
        px: i32,
        py: i32,
        outcomes: &mut Vec<DesktopOutcome>,
    ) -> bool {
        if !self
            .top_bar_rect()
            .is_some_and(|b| b.contains_point(px, py))
        {
            return false;
        }
        if self
            .top_bar_overview_rect()
            .is_some_and(|r| r.contains_point(px, py))
        {
            self.dismiss_tray_popup();
            self.toggle_shell_overlay(ShellOverlayKind::MissionControl);
            return true;
        }
        if self
            .top_bar_tiling_pill_rect()
            .is_some_and(|r| r.contains_point(px, py))
        {
            self.toggle_workspace_tiling();
            return true;
        }
        let clk = self.top_bar_clock_rect();
        let _ = self.handle_ws_and_tray_click(px, py, clk, outcomes);
        true
    }

    fn handle_dock_click(&mut self, px: i32, py: i32, outcomes: &mut Vec<DesktopOutcome>) -> bool {
        if !self.dock_rect().is_some_and(|d| d.contains_point(px, py)) {
            return false;
        }
        if self.shell_config.layout_mode == ShellLayoutMode::FullTaskbar {
            if full_taskbar_overview_rect(self).is_some_and(|r| r.contains_point(px, py)) {
                self.dismiss_tray_popup();
                self.toggle_shell_overlay(ShellOverlayKind::MissionControl);
                return true;
            }
            if full_taskbar_search_rect(self).is_some_and(|r| r.contains_point(px, py)) {
                self.dismiss_tray_popup();
                self.set_shell_overlay(ShellOverlayKind::None);
                self.trigger_pinned_app(0, "launcher", true, outcomes);
                return true;
            }
            let clk = full_taskbar_clock_rect(self);
            if self.handle_ws_and_tray_click(px, py, clk, outcomes) {
                return true;
            }
        }
        for idx in 0..DOCK_PINNED_APPS.len() {
            if self
                .dock_launcher_rect(idx)
                .is_some_and(|r| r.contains_point(px, py))
            {
                self.dismiss_tray_popup();
                self.set_shell_overlay(ShellOverlayKind::None);
                let launch_id = dock_pinned_id(idx);
                self.trigger_pinned_app(idx, launch_id, true, outcomes);
                return true;
            }
        }
        for (wid, rect) in unpinned_tile_rects(self) {
            if rect.contains_point(px, py) {
                self.dismiss_tray_popup();
                self.set_shell_overlay(ShellOverlayKind::None);
                if self.window(wid).is_some_and(|w| w.active && w.visible) {
                    let _ = self.minimize_window(wid);
                } else if self.activate_window(wid).is_ok() {
                    outcomes.push(DesktopOutcome::WindowActivated(wid));
                }
                return true;
            }
        }
        self.dismiss_tray_popup();
        self.set_shell_overlay(ShellOverlayKind::None);
        true
    }

    fn handle_dock_right_click(&mut self, px: i32, py: i32) {
        for idx in 0..DOCK_PINNED_APPS.len() {
            if let Some(tile) = self.dock_launcher_rect(idx)
                && tile.contains_point(px, py)
            {
                let launch_id = String::from(dock_pinned_id(idx));
                let target_win = self
                    .windows
                    .iter()
                    .rev()
                    .find(|w| {
                        (w.flags & WIN_FLAG_FULLSCREEN) == 0
                            && (idx == 0 || (w.flags & WIN_FLAG_OVERLAY) == 0)
                            && pinned_index_for_window(&w.title) == Some(idx)
                    })
                    .map(|w| w.id);
                self.open_dock_menu(tile, launch_id, target_win, Some(idx));
                return;
            }
        }
        for (wid, tile) in unpinned_tile_rects(self) {
            if tile.contains_point(px, py) {
                self.open_dock_menu(tile, String::new(), Some(wid), None);
                return;
            }
        }
    }

    fn handle_scroll_event(
        &mut self,
        action: &'static str,
        delta: i32,
        outcomes: &mut Vec<DesktopOutcome>,
    ) {
        if delta == 0 {
            return;
        }
        let (px, py) = (self.pointer.x, self.pointer.y);
        // Route/consume scroll on open overlays first so wheel input never leaks into background windows.
        let overlay_hits = match self.m92.active_overlay {
            ShellOverlayKind::MissionControl => true,
            ShellOverlayKind::ControlCenter => self
                .control_center_rect()
                .is_some_and(|r| r.contains_point(px, py)),
            ShellOverlayKind::QuickAccessDrawer => self
                .quick_drawer_rect()
                .is_some_and(|r| r.contains_point(px, py)),
            ShellOverlayKind::SnapLayoutsPicker => self
                .snap_picker_rect()
                .is_some_and(|r| r.contains_point(px, py)),
            ShellOverlayKind::ClipboardHistory => self
                .clipboard_popup_rect()
                .is_some_and(|r| r.contains_point(px, py)),
            ShellOverlayKind::None => {
                self.active_tray_popup_rect()
                    .is_some_and(|r| r.contains_point(px, py))
                    || self
                        .window_menu
                        .is_some_and(|m| m.rect.contains_point(px, py))
                    || self
                        .dock_menu
                        .as_ref()
                        .is_some_and(|m| m.rect.contains_point(px, py))
            }
        };
        if overlay_hits {
            if action == "scroll"
                && self.m92.active_overlay == ShellOverlayKind::None
                && self.tray_popup == Some(TrayPopup::Calendar)
            {
                let _ = self.handle_calendar_popup_scroll(delta);
            }
            return;
        }
        let target = self
            .windows
            .iter()
            .rev()
            .find(|w| {
                w.visible && w.workspace == self.active_workspace && w.bounds.contains_point(px, py)
            })
            .map(|w| (w.id, self.window_client_rect(w)))
            .or_else(|| {
                self.active_window_id()
                    .and_then(|id| self.window(id).map(|w| (id, self.window_client_rect(w))))
            });
        if let Some((win_id, client)) = target {
            let node_id = if client.contains_point(px, py) {
                let cx = px.saturating_sub(client.x);
                let cy = py.saturating_sub(client.y);
                self.window(win_id)
                    .map_or(0, |w| hit_test_scroll_node(&w.tree, cx, cy, action))
            } else {
                0
            };
            outcomes.push(DesktopOutcome::Action(ActionEvent {
                window_id: win_id,
                node_id,
                action: String::from(action),
                arg: format!("{delta}"),
            }));
        }
    }
}

fn hit_test_scroll_node(tree: &SemanticTree, cx: i32, cy: i32, action: &str) -> NodeId {
    let mut best_explicit: Option<NodeId> = None;
    let mut best_any: Option<NodeId> = None;
    for id in tree.ordered_ids() {
        let Some(node) = tree.get(id) else {
            continue;
        };
        if node.is_disabled() || !node.bounds.contains_point(cx, cy) {
            continue;
        }
        if node.actions.iter().any(|a| a == action || a == "scroll") {
            best_explicit = Some(id);
        }
        best_any = Some(id);
    }
    best_explicit.or(best_any).unwrap_or(0)
}

pub(super) fn hit_test_node(tree: &SemanticTree, cx: i32, cy: i32) -> Option<NodeId> {
    let mut best_interactive: Option<NodeId> = None;
    let mut best_fallback: Option<NodeId> = None;
    for id in tree.ordered_ids() {
        let Some(node) = tree.get(id) else {
            continue;
        };
        if node.is_disabled() || !node.bounds.contains_point(cx, cy) {
            continue;
        }
        if matches!(node.role, Role::Button | Role::TextInput | Role::Link) || node.is_focusable() {
            best_interactive = Some(id);
        } else {
            best_fallback = Some(id);
        }
    }
    best_interactive.or(best_fallback)
}

pub(super) fn is_interactive_client_node(node: &SemanticNode) -> bool {
    !node.is_disabled()
        && (node.is_focusable()
            || node
                .actions
                .iter()
                .any(|a| matches!(a.as_str(), "click" | "drag" | "drag_file")))
}

pub(super) fn is_hoverable_client_node(node: &SemanticNode) -> bool {
    if node.is_disabled() {
        return false;
    }
    match node.role {
        Role::Button | Role::Link | Role::TextInput => true,
        Role::Document | Role::Window => false,
        _ => node.actions.iter().any(|a| a == "click"),
    }
}

pub(super) fn semantic_cursor_for_node(node: &SemanticNode) -> CursorShape {
    if node.is_disabled() {
        return CursorShape::Arrow;
    }
    match node.role {
        Role::TextInput => CursorShape::Text,
        Role::Document => {
            if node.actions.iter().any(|a| a == "drag" || a == "key") {
                CursorShape::Text
            } else {
                CursorShape::Arrow
            }
        }
        Role::Button | Role::Link => CursorShape::Hand,
        Role::Window => CursorShape::Arrow,
        _ => {
            if node.actions.iter().any(|a| a == "click") {
                CursorShape::Hand
            } else {
                CursorShape::Arrow
            }
        }
    }
}
