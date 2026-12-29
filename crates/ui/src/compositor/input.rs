// SPDX-License-Identifier: Apache-2.0
//! Hardware input dispatch, pointer hit-testing, drag/resize, and taskbar interaction.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::input::{ABS_MAX, InputEvent, InputOrigin, MouseButton};
use crate::semantic::{NodeId, Role, SemanticTree};

use super::shell_bar::{
    dock_pinned_id, full_taskbar_clock_rect, full_taskbar_overview_rect, full_taskbar_search_rect,
    is_window_maximized, pinned_index_for_window, unpinned_tile_rects,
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
                let px = self.pointer.x.saturating_add(dx).clamp(0, max_x);
                let py = self.pointer.y.saturating_add(dy).clamp(0, max_y);
                self.update_pointer_pos(px, py, &mut outcomes);
            }
            InputEvent::PointerScroll { delta } => {
                if delta != 0 {
                    let (px, py) = (self.pointer.x, self.pointer.y);
                    let target = self
                        .windows
                        .iter()
                        .rev()
                        .find(|w| {
                            w.visible
                                && w.workspace == self.active_workspace
                                && w.bounds.contains_point(px, py)
                        })
                        .map(|w| w.id)
                        .or_else(|| self.active_window_id());
                    if let Some(win_id) = target {
                        outcomes.push(DesktopOutcome::Action(ActionEvent {
                            window_id: win_id,
                            node_id: 0,
                            action: String::from("scroll"),
                            arg: format!("{delta}"),
                        }));
                    }
                }
            }
            InputEvent::PointerButton {
                button: MouseButton::Left,
                pressed: true,
            } => {
                self.pointer.left_down = true;
                self.pointer.visible = true;
                self.super_tap_clean = false;
                self.mark_cursor_dirty();
                let (px, py) = (self.pointer.x, self.pointer.y);

                // 0. Handle or dismiss active desktop right-click context menu first.
                if let Some(menu) = self.context_menu.take() {
                    self.mark_shadowed_dirty(menu.rect, crate::shadow::ShadowElevation::Floating);
                    if let Some(action_id) = menu.hit_item(px, py) {
                        outcomes.push(DesktopOutcome::LaunchRequested(String::from(action_id)));
                        return outcomes;
                    }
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

                // 1. Check active floating M92 popover internals, then shell bars, then M92
                //    Mission Control / outside-dismiss / Snap Assist, then Floating Dock.
                if self.handle_m92_popover_inner_click(px, py, &mut outcomes)
                    || self.handle_top_bar_click(px, py, &mut outcomes)
                    || (self.shell_config.layout_mode == ShellLayoutMode::FullTaskbar
                        && self.handle_dock_click(px, py, &mut outcomes))
                    || self.handle_m92_pointer_down(px, py, &mut outcomes)
                    || (self.shell_config.layout_mode == ShellLayoutMode::FloatingDock
                        && self.handle_dock_click(px, py, &mut outcomes))
                {
                    return outcomes;
                }

                // 2. Hit-test visible windows top-to-bottom.
                let scale = u32::from(self.scale_pct);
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
                            chrome::v5_client_rect(w.bounds, w.flags, scale),
                            is_window_maximized(self, w),
                        )
                    });

                if let Some((win_id, win_bounds, win_flags, win_client, is_max)) = hit {
                    let frameless = (win_flags
                        & (WIN_FLAG_FRAMELESS | WIN_FLAG_FULLSCREEN | WIN_FLAG_OVERLAY))
                        != 0;
                    if !frameless
                        && let Some(btn) =
                            WindowChrome::v5_hit_button(win_bounds, px, py, side, scale)
                    {
                        match btn {
                            ChromeButton::Close => {
                                if self.close_window(win_id).is_ok() {
                                    outcomes.push(DesktopOutcome::Action(ActionEvent {
                                        window_id: win_id,
                                        node_id: 0,
                                        action: String::from("close"),
                                        arg: String::new(),
                                    }));
                                    outcomes.push(DesktopOutcome::WindowClosed(win_id));
                                }
                            }
                            ChromeButton::Maximize => {
                                if let Ok(bounds) = self.toggle_maximize_window(win_id) {
                                    let client = WindowChrome::client_rect(bounds);
                                    outcomes.push(DesktopOutcome::WindowResized {
                                        id: win_id,
                                        w: bounds.w,
                                        h: bounds.h,
                                    });
                                    outcomes.push(DesktopOutcome::Action(ActionEvent {
                                        window_id: win_id,
                                        node_id: 0,
                                        action: String::from("resize"),
                                        arg: format!("{}x{}", client.w, client.h),
                                    }));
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
                        if self.activate_window(win_id).is_ok() {
                            self.paired_resize_partners.clear();
                            self.drag = Some(DragMode::Resize {
                                id: win_id,
                                edge,
                                start_px: px,
                                start_py: py,
                                start_bounds: win_bounds,
                            });
                            self.set_cursor_shape(edge.cursor_shape());
                            outcomes.push(DesktopOutcome::WindowActivated(win_id));
                        }
                    } else if !frameless
                        && WindowChrome::v5_title_bar_rect(win_bounds, scale).contains_point(px, py)
                    {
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
                    } else {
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
                            if let Some(node_id) = hit_node {
                                let (is_canvas_doc, drag_file_path) = self
                                    .window(win_id)
                                    .and_then(|w| w.tree.get(node_id))
                                    .map(|n| {
                                        let canvas = n.role == Role::Document
                                            && n.actions.iter().any(|a| a == "drag");
                                        let file_path =
                                            if n.actions.iter().any(|a| a == "drag_file")
                                                && !n.href.is_empty()
                                            {
                                                Some(n.href.clone())
                                            } else {
                                                None
                                            };
                                        (canvas, file_path)
                                    })
                                    .unwrap_or((false, None));
                                let mut focus_updated = false;
                                if let Some(win) = self.windows.iter_mut().find(|w| w.id == win_id)
                                    && win.tree.set_focus(node_id)
                                {
                                    focus_updated = true;
                                }
                                if focus_updated {
                                    self.mark_clamped_dirty(win_bounds);
                                }
                                let click_arg = if is_canvas_doc {
                                    self.drag = Some(DragMode::CanvasSelect {
                                        id: win_id,
                                        node_id,
                                        last_cx: cx,
                                        last_cy: cy,
                                    });
                                    if self.modifiers.shift {
                                        format!("{cx},{cy},shift")
                                    } else {
                                        format!("{cx},{cy}")
                                    }
                                } else {
                                    if let Some(path) = drag_file_path {
                                        self.drag = Some(DragMode::FileDrop {
                                            source_win: win_id,
                                            path,
                                            start_px: px,
                                            start_py: py,
                                            active: false,
                                        });
                                    }
                                    String::new()
                                };
                                outcomes.push(DesktopOutcome::Action(ActionEvent {
                                    window_id: win_id,
                                    node_id,
                                    action: String::from("click"),
                                    arg: click_arg,
                                }));
                            }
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
                self.mark_cursor_dirty();
                let (px, py) = (self.pointer.x, self.pointer.y);

                if let Some(prev) = self.context_menu.take() {
                    self.mark_shadowed_dirty(prev.rect, crate::shadow::ShadowElevation::Floating);
                }
                self.dismiss_tray_popup();
                if self.m92.active_overlay != ShellOverlayKind::None {
                    self.set_shell_overlay(ShellOverlayKind::None);
                }
                if self
                    .top_bar_rect()
                    .is_some_and(|r| r.contains_point(px, py))
                    || self.dock_rect().is_some_and(|r| r.contains_point(px, py))
                {
                    return outcomes;
                }
                let scale = u32::from(self.scale_pct);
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
                            chrome::v5_client_rect(w.bounds, w.flags, scale),
                        )
                    });
                if let Some((win_id, win_bounds, win_flags, client)) = hit {
                    let was_active = self.active_window_id() == Some(win_id);
                    if self.activate_window(win_id).is_ok() && !was_active {
                        outcomes.push(DesktopOutcome::WindowActivated(win_id));
                    }
                    let frameless = (win_flags
                        & (WIN_FLAG_FRAMELESS | WIN_FLAG_FULLSCREEN | WIN_FLAG_OVERLAY))
                        != 0;
                    if !frameless
                        && WindowChrome::v5_hit_button(win_bounds, px, py, side, scale)
                            == Some(ChromeButton::Maximize)
                    {
                        let anchor = WindowChrome::v5_button_rects(win_bounds, side, scale)
                            .into_iter()
                            .find(|&(b, _)| b == ChromeButton::Maximize)
                            .map(|(_, r)| r);
                        self.open_snap_picker(win_id, anchor);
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
                    let menu = DesktopContextMenu::at(px, py, self.work_area());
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
        if let Some(pr) = self.active_tray_popup_rect() {
            self.mark_shadowed_dirty(pr, crate::shadow::ShadowElevation::Floating);
        }
        self.mark_shell_bars_dirty();
    }

    fn dispatch_tray_icon_click(&mut self, idx: usize, outcomes: &mut Vec<DesktopOutcome>) {
        match idx {
            0 => {
                self.dismiss_tray_popup();
                self.set_shell_overlay(ShellOverlayKind::None);
                outcomes.push(DesktopOutcome::LaunchRequested(String::from("approvals")));
            }
            1 | 3 => {
                self.dismiss_tray_popup();
                self.set_shell_overlay(ShellOverlayKind::None);
                outcomes.push(DesktopOutcome::LaunchRequested(String::from("settings")));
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
                outcomes.push(DesktopOutcome::LaunchRequested(String::from("launcher")));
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
                let minimized = self
                    .windows
                    .iter()
                    .rev()
                    .find(|w| {
                        !w.visible
                            && w.workspace == self.active_workspace
                            && (w.flags & (WIN_FLAG_OVERLAY | WIN_FLAG_FULLSCREEN)) == 0
                            && pinned_index_for_window(&w.title) == Some(idx)
                    })
                    .map(|w| w.id);
                if let Some(wid) = minimized {
                    if self.activate_window(wid).is_ok() {
                        outcomes.push(DesktopOutcome::WindowActivated(wid));
                    }
                } else {
                    outcomes.push(DesktopOutcome::LaunchRequested(String::from(
                        dock_pinned_id(idx),
                    )));
                }
                return true;
            }
        }
        for (wid, rect) in unpinned_tile_rects(self) {
            if rect.contains_point(px, py) {
                self.dismiss_tray_popup();
                if self.activate_window(wid).is_ok() {
                    outcomes.push(DesktopOutcome::WindowActivated(wid));
                }
                return true;
            }
        }
        true
    }
}

fn hit_test_node(tree: &SemanticTree, cx: i32, cy: i32) -> Option<NodeId> {
    let mut best_interactive: Option<NodeId> = None;
    let mut best_fallback: Option<NodeId> = None;
    for id in tree.ordered_ids() {
        let Some(node) = tree.get(id) else {
            continue;
        };
        if !node.bounds.contains_point(cx, cy) {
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
