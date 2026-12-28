// SPDX-License-Identifier: Apache-2.0
//! Hardware input dispatch, pointer hit-testing, drag/resize, and taskbar interaction.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::icons::CursorShape;
use crate::input::{
    ABS_MAX, InputEvent, InputOrigin, KEY_LEFTALT, KEY_LEFTCTRL, KEY_LEFTMETA, KEY_LEFTSHIFT,
    KEY_RIGHTALT, KEY_RIGHTCTRL, KEY_RIGHTMETA, KEY_RIGHTSHIFT, KeyKind, MouseButton,
    translate_key,
};
use crate::semantic::{NodeId, Role, SemanticNode, SemanticTree};

use super::shell_bar::{
    DOCK_EDGE_REVEAL_PX, dock_hover_dirty_rect, dock_nominal_top_y, dock_pinned_id,
    full_taskbar_clock_rect, full_taskbar_overview_rect, full_taskbar_search_rect,
    has_active_fullscreen, hit_dock_tile_index, is_window_maximized, pinned_index_for_window,
    unpinned_tile_rects,
};
use super::shell_theme::{ShellLayoutMode, dp};
use super::snap_tiling::{compute_edge_resize_bounds, edge_snap_at};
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
                    self.mark_clamped_dirty(menu.rect);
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
                                    self.mark_clamped_dirty(popup_rect);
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
                self.pointer.left_down = false;
                let (px, py) = (self.pointer.x, self.pointer.y);
                if self.handle_mission_control_up(px, py, &mut outcomes) {
                    return outcomes;
                }
                let preview = self.snap_preview.take();
                let top_bar_zone = self.m92.top_snap_bar_hover.take();
                let top_bar_was_active = self.m92.top_snap_bar_active;
                self.m92.top_snap_bar_active = false;
                match self.drag.take() {
                    Some(DragMode::VolumeSlider { .. }) => {}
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
                                let client = WindowChrome::client_rect(new_bounds);
                                outcomes.push(DesktopOutcome::WindowResized {
                                    id,
                                    w: new_bounds.w,
                                    h: new_bounds.h,
                                });
                                outcomes.push(DesktopOutcome::Action(ActionEvent {
                                    window_id: id,
                                    node_id: 0,
                                    action: String::from("resize"),
                                    arg: format!("{}x{}", client.w, client.h),
                                }));
                            }
                        } else if let Some(snap) = preview {
                            self.mark_full_dirty();
                            if let Some(win) = self.windows.iter_mut().find(|w| w.id == id)
                                && win.restore_bounds.is_none()
                            {
                                win.restore_bounds = Some(origin_bounds);
                            }
                            if let Ok(new_bounds) = self.snap_window(id, snap) {
                                let client = WindowChrome::client_rect(new_bounds);
                                outcomes.push(DesktopOutcome::WindowResized {
                                    id,
                                    w: new_bounds.w,
                                    h: new_bounds.h,
                                });
                                outcomes.push(DesktopOutcome::Action(ActionEvent {
                                    window_id: id,
                                    node_id: 0,
                                    action: String::from("resize"),
                                    arg: format!("{}x{}", client.w, client.h),
                                }));
                            }
                        } else if top_bar_was_active {
                            self.mark_full_dirty();
                        }
                    }
                    Some(DragMode::Resize { id, .. }) => {
                        if let Some(win) = self.window(id) {
                            let client = win.client_rect();
                            outcomes.push(DesktopOutcome::Action(ActionEvent {
                                window_id: id,
                                node_id: 0,
                                action: String::from("resize"),
                                arg: format!("{}x{}", client.w, client.h),
                            }));
                        }
                        let partners = core::mem::take(&mut self.paired_resize_partners);
                        for pid in partners {
                            if let Some(win) = self.window(pid) {
                                let client = win.client_rect();
                                outcomes.push(DesktopOutcome::Action(ActionEvent {
                                    window_id: pid,
                                    node_id: 0,
                                    action: String::from("resize"),
                                    arg: format!("{}x{}", client.w, client.h),
                                }));
                            }
                        }
                        self.update_hover_states(self.pointer.x, self.pointer.y);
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
                    _ => {
                        if preview.is_some() {
                            self.mark_full_dirty();
                        }
                    }
                }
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
                    self.mark_clamped_dirty(prev.rect);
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
                    self.mark_clamped_dirty(menu.rect);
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
                match code {
                    KEY_LEFTSHIFT | KEY_RIGHTSHIFT => {
                        if pressed {
                            self.super_tap_clean = false;
                        }
                        self.modifiers.shift = pressed;
                        return outcomes;
                    }
                    KEY_LEFTCTRL | KEY_RIGHTCTRL => {
                        if pressed {
                            self.super_tap_clean = false;
                        }
                        self.modifiers.ctrl = pressed;
                        return outcomes;
                    }
                    KEY_LEFTALT => {
                        if pressed {
                            self.super_tap_clean = false;
                        }
                        self.modifiers.alt = pressed;
                        if !pressed && self.alt_tab.take().is_some() {
                            self.mark_full_dirty();
                        }
                        return outcomes;
                    }
                    KEY_RIGHTALT => {
                        if pressed {
                            self.super_tap_clean = false;
                        }
                        self.modifiers.altgr = pressed;
                        return outcomes;
                    }
                    KEY_LEFTMETA | KEY_RIGHTMETA => {
                        if pressed && !self.modifiers.meta {
                            self.super_tap_clean = true;
                        } else if !pressed && self.super_tap_clean {
                            self.super_tap_clean = false;
                            self.modifiers.meta = false;
                            self.toggle_shell_overlay(ShellOverlayKind::MissionControl);
                            return outcomes;
                        }
                        self.modifiers.meta = pressed;
                        return outcomes;
                    }
                    _ => {
                        if pressed {
                            self.super_tap_clean = false;
                        }
                    }
                }
                if !pressed {
                    return outcomes;
                }
                let Some(kind) =
                    translate_key(self.keymap, code, self.modifiers, &mut self.dead_key)
                else {
                    return outcomes;
                };
                if kind == KeyKind::Escape {
                    if let Some(menu) = self.context_menu.take() {
                        self.mark_clamped_dirty(menu.rect);
                        return outcomes;
                    }
                    if self.dismiss_tray_popup() {
                        return outcomes;
                    }
                    if let Some(switcher) = self.alt_tab.take() {
                        if let Some(orig) = switcher.original
                            && self.activate_window(orig).is_ok()
                        {
                            outcomes.push(DesktopOutcome::WindowActivated(orig));
                        }
                        self.mark_full_dirty();
                        return outcomes;
                    }
                }
                if self.handle_m92_key(kind) {
                    return outcomes;
                }
                if kind == KeyKind::PrintScreen
                    || (matches!(kind, KeyKind::Char('s' | 'S'))
                        && self.modifiers.ctrl
                        && self.modifiers.shift
                        && !self.modifiers.alt)
                {
                    outcomes.push(DesktopOutcome::LaunchRequested(String::from("screenshot")));
                    return outcomes;
                }
                if kind == KeyKind::Tab && self.modifiers.alt {
                    if let Some(next_id) = self.step_alt_tab(self.modifiers.shift) {
                        outcomes.push(DesktopOutcome::WindowActivated(next_id));
                    }
                    return outcomes;
                }
                if matches!(kind, KeyKind::Char('l' | 'L'))
                    && self.modifiers.ctrl
                    && self.modifiers.alt
                {
                    outcomes.push(DesktopOutcome::LaunchRequested(String::from("lock")));
                    return outcomes;
                }
                if kind == KeyKind::Char(' ') && self.modifiers.alt && !self.modifiers.ctrl {
                    outcomes.push(DesktopOutcome::LaunchRequested(String::from("launcher")));
                    return outcomes;
                }
                // Ctrl+Alt+1..4 switches virtual desktop; Ctrl+Alt+Shift+1..4 moves active window.
                if self.modifiers.ctrl && self.modifiers.alt {
                    let target_ws = match code {
                        crate::input::KEY_1 => Some(0u8),
                        crate::input::KEY_2 => Some(1u8),
                        crate::input::KEY_3 => Some(2u8),
                        crate::input::KEY_4 => Some(3u8),
                        _ => None,
                    };
                    if let Some(ws) = target_ws {
                        if self.modifiers.shift
                            && let Some(active_id) = self.active_window_id()
                        {
                            let _ = self.move_window_to_workspace(active_id, ws);
                        }
                        if self.switch_workspace(ws)
                            && let Some(active_id) = self.active_window_id()
                        {
                            outcomes.push(DesktopOutcome::WindowActivated(active_id));
                        }
                        return outcomes;
                    }
                }
                if (self.modifiers.alt || self.modifiers.meta)
                    && !self.modifiers.ctrl
                    && let Some(snap) = match (self.modifiers.shift, kind) {
                        (false, KeyKind::Left) => Some(WindowSnap::Left),
                        (false, KeyKind::Right) => Some(WindowSnap::Right),
                        (false, KeyKind::Up) => Some(WindowSnap::Maximize),
                        (false, KeyKind::Down) => Some(WindowSnap::Restore),
                        (true, KeyKind::Left) => Some(WindowSnap::TopLeft),
                        (true, KeyKind::Right) => Some(WindowSnap::TopRight),
                        (true, KeyKind::Up) => Some(WindowSnap::BottomLeft),
                        (true, KeyKind::Down) => Some(WindowSnap::BottomRight),
                        _ => None,
                    }
                {
                    if let Some(win_id) = self.active_window_id()
                        && let Ok(new_bounds) = self.snap_window(win_id, snap)
                    {
                        let client = WindowChrome::client_rect(new_bounds);
                        outcomes.push(DesktopOutcome::WindowResized {
                            id: win_id,
                            w: new_bounds.w,
                            h: new_bounds.h,
                        });
                        outcomes.push(DesktopOutcome::Action(ActionEvent {
                            window_id: win_id,
                            node_id: 0,
                            action: String::from("resize"),
                            arg: format!("{}x{}", client.w, client.h),
                        }));
                    }
                    return outcomes;
                }
                let Some(win_id) = self.active_window_id() else {
                    return outcomes;
                };
                match kind {
                    KeyKind::Tab => {
                        self.focus_visible = true;
                        let focused_doc_wants_tab = self
                            .window(win_id)
                            .and_then(|w| w.tree.focused_node().and_then(|id| w.tree.get(id)))
                            .is_some_and(|n| {
                                n.role == Role::Document && n.actions.iter().any(|a| a == "key")
                            });
                        if focused_doc_wants_tab {
                            let node_id = self
                                .window(win_id)
                                .and_then(|w| w.tree.focused_node())
                                .unwrap_or(0);
                            outcomes.push(DesktopOutcome::Action(ActionEvent {
                                window_id: win_id,
                                node_id,
                                action: String::from("key"),
                                arg: String::from("Tab"),
                            }));
                        } else if let Ok(Some(focused_id)) = if self.modifiers.shift {
                            self.focus_prev(win_id)
                        } else {
                            self.focus_next(win_id)
                        } {
                            if self.a11y.screen_reader {
                                let _ = self.record_screen_reader_focus(win_id, focused_id);
                            }
                            if self.a11y.magnifier_pct > 100 {
                                self.mark_magnifier_dirty();
                            }
                            outcomes.push(DesktopOutcome::Action(ActionEvent {
                                window_id: win_id,
                                node_id: focused_id,
                                action: String::from("focus"),
                                arg: String::new(),
                            }));
                        } else {
                            let node_id = self
                                .window(win_id)
                                .and_then(|w| w.tree.focused_node())
                                .unwrap_or(0);
                            outcomes.push(DesktopOutcome::Action(ActionEvent {
                                window_id: win_id,
                                node_id,
                                action: String::from("key"),
                                arg: String::from("Tab"),
                            }));
                        }
                    }
                    KeyKind::Backspace => {
                        if let Some(ev) = self.edit_focused_text_input(
                            win_id,
                            |v| {
                                v.pop();
                            },
                            "key",
                            String::from("Backspace"),
                        ) {
                            outcomes.push(DesktopOutcome::Action(ev));
                        }
                    }
                    KeyKind::Enter => {
                        if let Some(ev) = self.activate_focused(win_id, "Enter", true) {
                            outcomes.push(DesktopOutcome::Action(ev));
                        }
                    }
                    KeyKind::Char(' ')
                        if !self.modifiers.ctrl
                            && !self.modifiers.alt
                            && self.focused_is_pressable(win_id) =>
                    {
                        if let Some(ev) = self.activate_focused(win_id, " ", false) {
                            outcomes.push(DesktopOutcome::Action(ev));
                        }
                    }
                    KeyKind::Char(ch) if self.modifiers.ctrl && matches!(ch, 'c' | 'C') => {
                        let focused = self
                            .window(win_id)
                            .and_then(|w| w.tree.focused_node())
                            .unwrap_or(0);
                        let copied = self
                            .window(win_id)
                            .and_then(|w| w.tree.get(focused))
                            .filter(|n| n.role == Role::TextInput)
                            .map(|n| n.value.clone());
                        if let Some(text) = copied {
                            self.set_clipboard(&text);
                        }
                        outcomes.push(DesktopOutcome::Action(ActionEvent {
                            window_id: win_id,
                            node_id: focused,
                            action: String::from("clipboard_copy"),
                            arg: self.clipboard.clone(),
                        }));
                    }
                    KeyKind::Char(ch) if self.modifiers.ctrl && matches!(ch, 'v' | 'V') => {
                        let clip_text = self.clipboard.clone();
                        let fallback = clip_text.clone();
                        if let Some(ev) = self.edit_focused_text_input(
                            win_id,
                            |v| v.push_str(&clip_text),
                            "clipboard_paste",
                            fallback,
                        ) {
                            outcomes.push(DesktopOutcome::Action(ev));
                        }
                    }
                    KeyKind::Char(ch) if self.modifiers.ctrl && matches!(ch, 'x' | 'X') => {
                        let mut cut_text: Option<String> = None;
                        let ev = self.edit_focused_text_input(
                            win_id,
                            |v| {
                                cut_text = Some(v.clone());
                                v.clear();
                            },
                            "clipboard_cut",
                            String::new(),
                        );
                        if let Some(text) = cut_text {
                            self.set_clipboard(&text);
                        }
                        if let Some(ev) = ev {
                            outcomes.push(DesktopOutcome::Action(ev));
                        }
                    }
                    KeyKind::Char(ch)
                        if self.modifiers.ctrl
                            && !self.modifiers.alt
                            && !self.modifiers.altgr
                            && matches!(
                                ch.to_ascii_lowercase(),
                                'a' | 's'
                                    | 'f'
                                    | 'w'
                                    | 'r'
                                    | 'n'
                                    | 't'
                                    | 'l'
                                    | 'q'
                                    | 'd'
                                    | 'z'
                                    | 'y'
                            ) =>
                    {
                        let focused = self
                            .window(win_id)
                            .and_then(|w| w.tree.focused_node())
                            .unwrap_or(0);
                        let shortcut = match ch.to_ascii_lowercase() {
                            'a' => "ctrl+a",
                            's' => "ctrl+s",
                            'f' => "ctrl+f",
                            'w' => "ctrl+w",
                            'r' => "ctrl+r",
                            't' => "ctrl+t",
                            'l' => "ctrl+l",
                            'q' => "ctrl+q",
                            'd' => "ctrl+d",
                            'z' => "ctrl+z",
                            'y' => "ctrl+y",
                            _ => "ctrl+n",
                        };
                        outcomes.push(DesktopOutcome::Action(ActionEvent {
                            window_id: win_id,
                            node_id: focused,
                            action: String::from("shortcut"),
                            arg: String::from(shortcut),
                        }));
                    }
                    KeyKind::Char(ch) => {
                        let mut s = String::new();
                        s.push(ch);
                        if let Some(ev) =
                            self.edit_focused_text_input(win_id, |v| v.push(ch), "key", s)
                        {
                            outcomes.push(DesktopOutcome::Action(ev));
                        }
                    }
                    KeyKind::Escape
                    | KeyKind::Delete
                    | KeyKind::Home
                    | KeyKind::End
                    | KeyKind::Up
                    | KeyKind::Down
                    | KeyKind::Left
                    | KeyKind::Right
                    | KeyKind::PageUp
                    | KeyKind::PageDown
                    | KeyKind::PrintScreen => {
                        let base = match kind {
                            KeyKind::Escape => "Escape",
                            KeyKind::Delete => "Delete",
                            KeyKind::Home => "Home",
                            KeyKind::End => "End",
                            KeyKind::Up => "Up",
                            KeyKind::Down => "Down",
                            KeyKind::Left => "Left",
                            KeyKind::Right => "Right",
                            KeyKind::PageUp => "PageUp",
                            KeyKind::PageDown => "PageDown",
                            _ => "",
                        };
                        let arg = if self.modifiers.shift
                            && matches!(
                                kind,
                                KeyKind::Home
                                    | KeyKind::End
                                    | KeyKind::Up
                                    | KeyKind::Down
                                    | KeyKind::Left
                                    | KeyKind::Right
                                    | KeyKind::PageUp
                                    | KeyKind::PageDown
                            ) {
                            format!("Shift+{base}")
                        } else {
                            String::from(base)
                        };
                        let node_id = self
                            .window(win_id)
                            .and_then(|w| w.tree.focused_node())
                            .unwrap_or(0);
                        outcomes.push(DesktopOutcome::Action(ActionEvent {
                            window_id: win_id,
                            node_id,
                            action: String::from("key"),
                            arg,
                        }));
                    }
                }
            }
        }
        outcomes
    }

    /// True when the focused node reacts to a press, as opposed to consuming text or raw keys.
    fn focused_is_pressable(&self, win_id: WindowId) -> bool {
        self.window(win_id)
            .and_then(|w| w.tree.focused_node().and_then(|id| w.tree.get(id)))
            .is_some_and(SemanticNode::is_pressable)
    }

    /// Builds the event for activating the focused node from the keyboard: pressable nodes
    /// click, text inputs submit (`Enter` only), anything else receives the raw key.
    fn activate_focused(&self, win_id: WindowId, key: &str, submit: bool) -> Option<ActionEvent> {
        let win = self.window(win_id)?;
        let node = win.tree.focused_node().and_then(|id| win.tree.get(id));
        let (action, arg) = match node {
            Some(n) if n.is_pressable() => ("click", String::new()),
            Some(n) if submit && n.role == Role::TextInput => ("submit", n.value.clone()),
            _ => ("key", String::from(key)),
        };
        Some(ActionEvent {
            window_id: win_id,
            node_id: node.map_or(0, |n| n.id),
            action: String::from(action),
            arg,
        })
    }

    fn edit_focused_text_input<F: FnOnce(&mut String)>(
        &mut self,
        win_id: WindowId,
        mutate: F,
        fallback_action: &'static str,
        fallback_arg: String,
    ) -> Option<ActionEvent> {
        let mut dirty_bounds = None;
        let ev = if let Some(win) = self.windows.iter_mut().find(|w| w.id == win_id) {
            let focused = win.tree.focused_node();
            if let Some(node_id) = focused
                && let Some(node) = win.tree.get_mut(node_id)
                && node.role == Role::TextInput
            {
                mutate(&mut node.value);
                let new_val = node.value.clone();
                dirty_bounds = Some(win.bounds);
                Some(ActionEvent {
                    window_id: win_id,
                    node_id,
                    action: String::from("set_value"),
                    arg: new_val,
                })
            } else {
                Some(ActionEvent {
                    window_id: win_id,
                    node_id: focused.unwrap_or(0),
                    action: String::from(fallback_action),
                    arg: fallback_arg,
                })
            }
        } else {
            None
        };
        if let Some(bounds) = dirty_bounds {
            self.mark_clamped_dirty(bounds);
        }
        ev
    }

    fn toggle_tray_popup(&mut self, popup: TrayPopup) {
        if self.tray_popup == Some(popup) {
            self.dismiss_tray_popup();
            return;
        }
        self.dismiss_tray_popup();
        self.tray_popup = Some(popup);
        if let Some(pr) = self.active_tray_popup_rect() {
            self.mark_clamped_dirty(pr);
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

    fn update_hover_states(&mut self, px: i32, py: i32) {
        let scale = u32::from(self.scale_pct);

        // 1. Intelligent Dodge bottom-edge reveal for FloatingDock.
        if self.shell_config.layout_mode == ShellLayoutMode::FloatingDock
            && !has_active_fullscreen(self)
        {
            let edge_y = self.height().saturating_sub(DOCK_EDGE_REVEAL_PX as u32) as i32;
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

        // 2. Dock/Taskbar tile hover transition (repaints only on transition).
        let next_dock_hover = hit_dock_tile_index(self, px, py);
        if next_dock_hover != self.hovered_dock_idx {
            self.hovered_dock_idx = next_dock_hover;
            if let Some(r) = dock_hover_dirty_rect(self) {
                self.mark_clamped_dirty(r);
            } else {
                let h = dp(116, u32::from(self.scale_pct)).min(self.surface.height());
                let y = self.surface.height().saturating_sub(h) as i32;
                self.mark_clamped_dirty(Rect::new(0, y, self.surface.width(), h));
            }
        }

        let over_shell_bar = self
            .top_bar_rect()
            .is_some_and(|r| r.contains_point(px, py))
            || self.dock_rect().is_some_and(|r| r.contains_point(px, py));

        // 3. Forge Capsules hover + dynamic 8-edge/4-corner resize CursorShape.
        let top_win = if over_shell_bar {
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
                    WindowChrome::v5_hit_button(
                        bounds,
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
            for wid in [old.map(|(id, _)| id), next_chrome_btn.map(|(id, _)| id)]
                .into_iter()
                .flatten()
            {
                if let Some(bounds) = self.window(wid).map(|w| w.bounds) {
                    let bar = WindowChrome::v5_title_bar_rect(bounds, scale);
                    self.mark_clamped_dirty(bar);
                }
            }
        }

        let next_cursor = if next_chrome_btn.is_some() || over_shell_bar {
            CursorShape::Arrow
        } else if let Some((_, bounds, flags, is_max)) = top_win {
            let decorated =
                (flags & (WIN_FLAG_FRAMELESS | WIN_FLAG_FULLSCREEN | WIN_FLAG_OVERLAY)) == 0;
            if decorated && !is_max {
                WindowChrome::v5_hit_resize_edge(bounds, px, py, scale)
                    .map_or(CursorShape::Arrow, ResizeEdge::cursor_shape)
            } else {
                CursorShape::Arrow
            }
        } else {
            CursorShape::Arrow
        };
        self.set_cursor_shape(next_cursor);
    }

    fn update_pointer_pos(&mut self, px: i32, py: i32, outcomes: &mut Vec<DesktopOutcome>) {
        let moved = !self.pointer.visible || self.pointer.x != px || self.pointer.y != py;
        self.pointer.x = px;
        self.pointer.y = py;
        self.pointer.visible = true;
        if moved {
            self.cursor_only_dirty = true;
        }
        if let Some(menu) = self.context_menu {
            self.mark_clamped_dirty(menu.rect);
        }
        if let Some(popup_rect) = self.active_tray_popup_rect() {
            self.mark_clamped_dirty(popup_rect);
        }
        if self.a11y.magnifier_pct > 100 {
            self.mark_magnifier_dirty();
        }
        if self.handle_m92_pointer_move(px, py) {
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
                    if py.saturating_sub(start_py) <= 12 {
                        return;
                    }
                    let scale = u32::from(self.scale_pct);
                    let work = self.work_area();
                    let saved = self
                        .windows
                        .iter_mut()
                        .find(|w| w.id == id)
                        .and_then(|w| w.restore_bounds.take())
                        .unwrap_or_else(|| {
                            Rect::new(
                                work.x + 60,
                                work.y + 40,
                                ((work.w * 2) / 3).max(MIN_WINDOW_WIDTH),
                                ((work.h * 2) / 3).max(MIN_WINDOW_HEIGHT),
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
                if self.move_window(id, target_x, target_y).is_ok()
                    && let Some(win) = self.window(id)
                {
                    outcomes.push(DesktopOutcome::WindowMoved {
                        id,
                        x: win.bounds.x,
                        y: win.bounds.y,
                    });
                }
                self.update_top_snap_bar_drag(px, py);
                let next_preview = edge_snap_at(px, py, self.work_area());
                if next_preview != self.snap_preview {
                    self.snap_preview = next_preview;
                    self.mark_full_dirty();
                }
            }
            Some(DragMode::Resize {
                id,
                edge,
                start_px,
                start_py,
                start_bounds,
            }) => {
                let Some(old_bounds) = self.window(id).map(|w| w.bounds) else {
                    return;
                };
                let dx = px.saturating_sub(start_px);
                let dy = py.saturating_sub(start_py);
                let work = self.work_area();
                let new_bounds =
                    compute_edge_resize_bounds(start_bounds, edge, dx, dy, self.width(), work);
                self.apply_paired_edge_resize(id, edge, old_bounds, new_bounds, outcomes);
            }
            Some(DragMode::CanvasSelect {
                id,
                node_id,
                last_cx,
                last_cy,
            }) => {
                let scale = u32::from(self.scale_pct);
                if let Some(win) = self.window(id) {
                    let client = chrome::v5_client_rect(win.bounds, win.flags, scale);
                    let cx = px.saturating_sub(client.x).clamp(0, client.w as i32);
                    let cy = py.saturating_sub(client.y).clamp(0, client.h as i32);
                    if (cx - last_cx).abs() >= 4 || (cy - last_cy).abs() >= 6 {
                        self.drag = Some(DragMode::CanvasSelect {
                            id,
                            node_id,
                            last_cx: cx,
                            last_cy: cy,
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
                let now_active = active || (px - start_px).abs() >= 8 || (py - start_py).abs() >= 8;
                if now_active {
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
