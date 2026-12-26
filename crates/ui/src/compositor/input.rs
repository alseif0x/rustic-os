// SPDX-License-Identifier: Apache-2.0
//! Hardware input dispatch, pointer hit-testing, drag/resize, and taskbar interaction.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::input::{
    ABS_MAX, InputEvent, KEY_LEFTALT, KEY_LEFTCTRL, KEY_LEFTMETA, KEY_LEFTSHIFT, KEY_RIGHTALT,
    KEY_RIGHTCTRL, KEY_RIGHTMETA, KEY_RIGHTSHIFT, KeyKind, MouseButton, translate_key,
};
use crate::semantic::{NodeId, Role, SemanticTree};

use super::*;

impl Desktop {
    /// Processes a normalized pointer or keyboard [`InputEvent`], updating focus, window drag,
    /// resize, taskbar interaction, and active window actions.
    /// close/taskbar chrome, semantic controls, and dirty damage, and returns all emitted outcomes.
    pub fn handle_input(&mut self, event: InputEvent) -> Vec<DesktopOutcome> {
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
                                    self.mark_clamped_dirty(self.status_bar_rect());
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
                        .tray_button_rect("volume")
                        .is_some_and(|r| r.contains_point(px, py));
                    let clicked_cal_anchor =
                        self.clock_rect().is_some_and(|r| r.contains_point(px, py));
                    if !clicked_vol_anchor && !clicked_cal_anchor {
                        self.dismiss_tray_popup();
                    }
                }

                // 1. Check taskbar launcher buttons, right system tray buttons, clock, and window pills.
                if self.status_bar_rect().contains_point(px, py) {
                    for btn in LAUNCHER_BUTTONS {
                        if let Some(btn_rect) = self.launcher_button_rect(btn.id)
                            && btn_rect.contains_point(px, py)
                        {
                            self.dismiss_tray_popup();
                            outcomes.push(DesktopOutcome::LaunchRequested(String::from(btn.id)));
                            return outcomes;
                        }
                    }
                    for btn in SYSTEM_TRAY_BUTTONS {
                        if let Some(btn_rect) = self.tray_button_rect(btn.id)
                            && btn_rect.contains_point(px, py)
                        {
                            if btn.id == "volume" {
                                if self.tray_popup == Some(TrayPopup::Volume) {
                                    self.dismiss_tray_popup();
                                } else {
                                    self.dismiss_tray_popup();
                                    self.tray_popup = Some(TrayPopup::Volume);
                                    if let Some(pr) = self.volume_popup_rect() {
                                        self.mark_clamped_dirty(pr);
                                    }
                                    self.mark_clamped_dirty(self.status_bar_rect());
                                }
                                return outcomes;
                            }
                            self.dismiss_tray_popup();
                            outcomes.push(DesktopOutcome::LaunchRequested(String::from(btn.id)));
                            return outcomes;
                        }
                    }
                    if let Some(clock_rect) = self.clock_rect()
                        && clock_rect.contains_point(px, py)
                    {
                        if self.tray_popup == Some(TrayPopup::Calendar) {
                            self.dismiss_tray_popup();
                        } else {
                            self.dismiss_tray_popup();
                            self.tray_popup = Some(TrayPopup::Calendar);
                            if let Some(pr) = self.calendar_popup_rect() {
                                self.mark_clamped_dirty(pr);
                            }
                            self.mark_clamped_dirty(self.status_bar_rect());
                        }
                        return outcomes;
                    }
                    for ws in 0..WORKSPACE_COUNT {
                        if let Some(ws_rect) = self.workspace_button_rect(ws)
                            && ws_rect.contains_point(px, py)
                        {
                            self.dismiss_tray_popup();
                            if self.switch_workspace(ws)
                                && let Some(active_id) = self.active_window_id()
                            {
                                outcomes.push(DesktopOutcome::WindowActivated(active_id));
                            }
                            return outcomes;
                        }
                    }
                    for (win_id, pill_rect) in self.taskbar_pills() {
                        if pill_rect.contains_point(px, py) {
                            self.dismiss_tray_popup();
                            if self.activate_window(win_id).is_ok() {
                                outcomes.push(DesktopOutcome::WindowActivated(win_id));
                            }
                            return outcomes;
                        }
                    }
                    return outcomes;
                }

                // 2. Hit-test visible windows top-to-bottom.
                let hit = self
                    .windows
                    .iter()
                    .rev()
                    .find(|w| {
                        w.visible
                            && w.workspace == self.active_workspace
                            && w.bounds.contains_point(px, py)
                    })
                    .map(|w| (w.id, w.bounds, w.flags, w.client_rect()));

                if let Some((win_id, win_bounds, win_flags, win_client)) = hit {
                    let frameless = (win_flags & (WIN_FLAG_FRAMELESS | WIN_FLAG_FULLSCREEN)) != 0;
                    if !frameless
                        && WindowChrome::close_button_rect(win_bounds).contains_point(px, py)
                    {
                        if self.close_window(win_id).is_ok() {
                            outcomes.push(DesktopOutcome::Action(ActionEvent {
                                window_id: win_id,
                                node_id: 0,
                                action: String::from("close"),
                                arg: String::new(),
                            }));
                            outcomes.push(DesktopOutcome::WindowClosed(win_id));
                        }
                    } else if !frameless
                        && WindowChrome::maximize_button_rect(win_bounds).contains_point(px, py)
                    {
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
                    } else if !frameless
                        && WindowChrome::minimize_button_rect(win_bounds).contains_point(px, py)
                    {
                        let _ = self.minimize_window(win_id);
                    } else if !frameless
                        && WindowChrome::resize_handle_rect(win_bounds).contains_point(px, py)
                    {
                        if self.activate_window(win_id).is_ok() {
                            self.drag = Some(DragMode::Resize {
                                id: win_id,
                                start_px: px,
                                start_py: py,
                                start_w: win_bounds.w,
                                start_h: win_bounds.h,
                            });
                            outcomes.push(DesktopOutcome::WindowActivated(win_id));
                        }
                    } else if !frameless
                        && WindowChrome::title_bar_rect(win_bounds).contains_point(px, py)
                    {
                        if self.activate_window(win_id).is_ok() {
                            self.drag = Some(DragMode::Move {
                                id: win_id,
                                off_x: px.saturating_sub(win_bounds.x),
                                off_y: py.saturating_sub(win_bounds.y),
                                origin_bounds: win_bounds,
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
                let preview = self.snap_preview.take();
                match self.drag.take() {
                    Some(DragMode::Move {
                        id, origin_bounds, ..
                    }) => {
                        if let Some(snap) = preview {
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
                self.mark_cursor_dirty();
                let (px, py) = (self.pointer.x, self.pointer.y);

                if let Some(prev) = self.context_menu.take() {
                    self.mark_clamped_dirty(prev.rect);
                }
                self.dismiss_tray_popup();
                if self.status_bar_rect().contains_point(px, py) {
                    return outcomes;
                }
                let hit = self
                    .windows
                    .iter()
                    .rev()
                    .find(|w| {
                        w.visible
                            && w.workspace == self.active_workspace
                            && w.bounds.contains_point(px, py)
                    })
                    .map(|w| (w.id, w.client_rect()));
                if let Some((win_id, client)) = hit {
                    let was_active = self.active_window_id() == Some(win_id);
                    if self.activate_window(win_id).is_ok() && !was_active {
                        outcomes.push(DesktopOutcome::WindowActivated(win_id));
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
                        DesktopContextMenu::at(px, py, self.surface.width(), self.surface.height());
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
                        self.modifiers.shift = pressed;
                        return outcomes;
                    }
                    KEY_LEFTCTRL | KEY_RIGHTCTRL => {
                        self.modifiers.ctrl = pressed;
                        return outcomes;
                    }
                    KEY_LEFTALT => {
                        self.modifiers.alt = pressed;
                        if !pressed && self.alt_tab.take().is_some() {
                            self.mark_full_dirty();
                        }
                        return outcomes;
                    }
                    KEY_RIGHTALT => {
                        self.modifiers.altgr = pressed;
                        return outcomes;
                    }
                    KEY_LEFTMETA | KEY_RIGHTMETA => {
                        self.modifiers.meta = pressed;
                        return outcomes;
                    }
                    _ => {}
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
                        let mut dirty_bounds = None;
                        let event =
                            if let Some(win) = self.windows.iter_mut().find(|w| w.id == win_id) {
                                let focused = win.tree.focused_node();
                                if let Some(node_id) = focused
                                    && let Some(node) = win.tree.get_mut(node_id)
                                    && node.role == Role::TextInput
                                {
                                    node.value.pop();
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
                                        action: String::from("key"),
                                        arg: String::from("Backspace"),
                                    })
                                }
                            } else {
                                None
                            };
                        if let Some(bounds) = dirty_bounds {
                            self.mark_clamped_dirty(bounds);
                        }
                        if let Some(ev) = event {
                            outcomes.push(DesktopOutcome::Action(ev));
                        }
                    }
                    KeyKind::Enter => {
                        if let Some(win) = self.windows.iter().find(|w| w.id == win_id) {
                            let focused = win.tree.focused_node();
                            let ev = if let Some(node_id) = focused
                                && let Some(node) = win.tree.get(node_id)
                            {
                                match node.role {
                                    Role::Button => ActionEvent {
                                        window_id: win_id,
                                        node_id,
                                        action: String::from("click"),
                                        arg: String::new(),
                                    },
                                    Role::TextInput => ActionEvent {
                                        window_id: win_id,
                                        node_id,
                                        action: String::from("submit"),
                                        arg: node.value.clone(),
                                    },
                                    _ => ActionEvent {
                                        window_id: win_id,
                                        node_id,
                                        action: String::from("key"),
                                        arg: String::from("Enter"),
                                    },
                                }
                            } else {
                                ActionEvent {
                                    window_id: win_id,
                                    node_id: 0,
                                    action: String::from("key"),
                                    arg: String::from("Enter"),
                                }
                            };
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
                        let mut dirty_bounds = None;
                        let event =
                            if let Some(win) = self.windows.iter_mut().find(|w| w.id == win_id) {
                                let focused = win.tree.focused_node();
                                if let Some(node_id) = focused
                                    && let Some(node) = win.tree.get_mut(node_id)
                                    && node.role == Role::TextInput
                                {
                                    node.value.push_str(&clip_text);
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
                                        action: String::from("clipboard_paste"),
                                        arg: clip_text,
                                    })
                                }
                            } else {
                                None
                            };
                        if let Some(bounds) = dirty_bounds {
                            self.mark_clamped_dirty(bounds);
                        }
                        if let Some(ev) = event {
                            outcomes.push(DesktopOutcome::Action(ev));
                        }
                    }
                    KeyKind::Char(ch) if self.modifiers.ctrl && matches!(ch, 'x' | 'X') => {
                        let mut dirty_bounds = None;
                        let mut cut_text: Option<String> = None;
                        let event =
                            if let Some(win) = self.windows.iter_mut().find(|w| w.id == win_id) {
                                let focused = win.tree.focused_node();
                                if let Some(node_id) = focused
                                    && let Some(node) = win.tree.get_mut(node_id)
                                    && node.role == Role::TextInput
                                {
                                    cut_text = Some(node.value.clone());
                                    node.value.clear();
                                    dirty_bounds = Some(win.bounds);
                                    Some(ActionEvent {
                                        window_id: win_id,
                                        node_id,
                                        action: String::from("set_value"),
                                        arg: String::new(),
                                    })
                                } else {
                                    Some(ActionEvent {
                                        window_id: win_id,
                                        node_id: focused.unwrap_or(0),
                                        action: String::from("clipboard_cut"),
                                        arg: String::new(),
                                    })
                                }
                            } else {
                                None
                            };
                        if let Some(text) = cut_text {
                            self.set_clipboard(&text);
                        }
                        if let Some(bounds) = dirty_bounds {
                            self.mark_clamped_dirty(bounds);
                        }
                        if let Some(ev) = event {
                            outcomes.push(DesktopOutcome::Action(ev));
                        }
                    }
                    KeyKind::Char(ch)
                        if self.modifiers.ctrl
                            && !self.modifiers.alt
                            && !self.modifiers.altgr
                            && matches!(
                                ch,
                                'a' | 'A'
                                    | 's'
                                    | 'S'
                                    | 'f'
                                    | 'F'
                                    | 'w'
                                    | 'W'
                                    | 'r'
                                    | 'R'
                                    | 'n'
                                    | 'N'
                                    | 't'
                                    | 'T'
                                    | 'l'
                                    | 'L'
                                    | 'q'
                                    | 'Q'
                                    | 'd'
                                    | 'D'
                                    | 'z'
                                    | 'Z'
                                    | 'y'
                                    | 'Y'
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
                        let mut dirty_bounds = None;
                        let event =
                            if let Some(win) = self.windows.iter_mut().find(|w| w.id == win_id) {
                                let focused = win.tree.focused_node();
                                if let Some(node_id) = focused
                                    && let Some(node) = win.tree.get_mut(node_id)
                                    && node.role == Role::TextInput
                                {
                                    node.value.push(ch);
                                    let new_val = node.value.clone();
                                    dirty_bounds = Some(win.bounds);
                                    Some(ActionEvent {
                                        window_id: win_id,
                                        node_id,
                                        action: String::from("set_value"),
                                        arg: new_val,
                                    })
                                } else {
                                    let mut s = String::new();
                                    s.push(ch);
                                    Some(ActionEvent {
                                        window_id: win_id,
                                        node_id: focused.unwrap_or(0),
                                        action: String::from("key"),
                                        arg: s,
                                    })
                                }
                            } else {
                                None
                            };
                        if let Some(bounds) = dirty_bounds {
                            self.mark_clamped_dirty(bounds);
                        }
                        if let Some(ev) = event {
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

        match self.drag.clone() {
            Some(DragMode::Move {
                id, off_x, off_y, ..
            }) => {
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
                let next_preview = edge_snap_at(
                    px,
                    py,
                    self.surface.width(),
                    self.surface
                        .height()
                        .saturating_sub(WindowChrome::STATUS_BAR_HEIGHT),
                );
                if next_preview != self.snap_preview {
                    self.snap_preview = next_preview;
                    self.mark_full_dirty();
                }
            }
            Some(DragMode::Resize {
                id,
                start_px,
                start_py,
                start_w,
                start_h,
            }) => {
                let delta_x = px.saturating_sub(start_px);
                let delta_y = py.saturating_sub(start_py);
                let new_w = (start_w as i32)
                    .saturating_add(delta_x)
                    .max(MIN_WINDOW_WIDTH as i32) as u32;
                let new_h = (start_h as i32)
                    .saturating_add(delta_y)
                    .max(MIN_WINDOW_HEIGHT as i32) as u32;
                if let Ok(actual) = self.resize_window(id, new_w, new_h) {
                    outcomes.push(DesktopOutcome::WindowResized {
                        id,
                        w: actual.w,
                        h: actual.h,
                    });
                }
            }
            Some(DragMode::CanvasSelect {
                id,
                node_id,
                last_cx,
                last_cy,
            }) => {
                if let Some(win) = self.window(id) {
                    let client = win.client_rect();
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
            None => {}
        }
    }
}

fn edge_snap_at(px: i32, py: i32, desk_w: u32, work_h: u32) -> Option<WindowSnap> {
    let w = desk_w as i32;
    let h = work_h as i32;
    if w < 320 || h < 200 {
        return None;
    }
    let at_left = px <= 10;
    let at_right = px >= w - 11;
    let at_top = py <= 6;
    let near_top = py <= 44;
    let near_bottom = py >= h - 44;
    if at_left && near_top {
        Some(WindowSnap::TopLeft)
    } else if at_right && near_top {
        Some(WindowSnap::TopRight)
    } else if at_left && near_bottom {
        Some(WindowSnap::BottomLeft)
    } else if at_right && near_bottom {
        Some(WindowSnap::BottomRight)
    } else if at_left {
        Some(WindowSnap::Left)
    } else if at_right {
        Some(WindowSnap::Right)
    } else if at_top {
        Some(WindowSnap::Maximize)
    } else {
        None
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
