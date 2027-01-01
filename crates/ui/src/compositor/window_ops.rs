// SPDX-License-Identifier: Apache-2.0
//! Window lifecycle, workspace placement, geometry, snapping, surface presentation,
//! and semantic tree / action dispatch for [`Desktop`].

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::color::Color;
use crate::semantic::{NodeId, Role, SemanticTree, WindowId};
use crate::surface::{Rect, Surface};

use super::damage_render::{
    cascade_window_bounds, clamp_normal_window_bounds, insert_window_z_order,
    resolve_window_bounds, validate_window_bounds_with_flags,
};
use super::{
    ActionEvent, Desktop, DesktopOutcome, DragMode, MAX_WINDOWS, UiError, WIN_FLAG_ALWAYS_ON_TOP,
    WIN_FLAG_CENTERED, WIN_FLAG_FRAMELESS, WIN_FLAG_FULLSCREEN, WIN_FLAG_OVERLAY, WORKSPACE_COUNT,
    Window, WindowChrome, WindowSnap, WindowSummary, chrome,
};

impl Desktop {
    /// Switches the active virtual desktop (`0..WORKSPACE_COUNT`), hiding windows on other
    /// workspaces and promoting the top-most visible window on the target workspace to active.
    pub fn switch_workspace(&mut self, ws: u8) -> bool {
        if ws >= WORKSPACE_COUNT || ws == self.active_workspace {
            return false;
        }
        self.active_workspace = ws;
        self.drag = None;
        self.snap_preview = None;
        self.alt_tab = None;
        self.window_menu = None;
        self.hovered_window_menu_item = None;
        self.hovered_node = None;
        self.pressed_node = None;
        self.pressed_inside = false;
        self.last_titlebar_click = None;
        self.last_client_click = None;
        self.text_select_all = false;
        self.show_desktop_restore.clear();
        self.settle_all_spring_animations();
        for w in &mut self.windows {
            w.active = false;
        }
        let mut promoted = None;
        if let Some(top) = self
            .windows
            .iter_mut()
            .rev()
            .find(|w| w.visible && w.workspace == ws)
        {
            top.active = true;
            promoted = Some(top.id);
        }
        self.sync_caret_for_active_window(promoted);
        self.maybe_apply_workspace_tiling();
        self.mark_full_dirty();
        true
    }

    /// Moves window `id` onto virtual desktop `ws` (`0..WORKSPACE_COUNT`).
    pub fn move_window_to_workspace(&mut self, id: WindowId, ws: u8) -> Result<(), UiError> {
        if ws >= WORKSPACE_COUNT {
            return Err(UiError::InvalidGeometry);
        }
        let pos = self
            .windows
            .iter()
            .position(|w| w.id == id)
            .ok_or(UiError::WindowNotFound)?;
        let old_ws = self.windows[pos].workspace;
        if old_ws == ws {
            return Ok(());
        }
        self.windows[pos].workspace = ws;
        if ws != self.active_workspace {
            self.windows[pos].active = false;
            self.clear_interaction_for_window(id);
            let mut promoted = None;
            if let Some(next) = self
                .windows
                .iter_mut()
                .rev()
                .find(|w| w.visible && w.workspace == self.active_workspace)
            {
                next.active = true;
                promoted = Some(next.id);
            }
            self.sync_caret_for_active_window(promoted);
        }
        self.maybe_apply_workspace_tiling();
        self.mark_full_dirty();
        Ok(())
    }

    /// Computes exact target desktop bounds for any [`WindowSnap`] tiling zone inside [`Self::work_area`].
    pub fn snap_bounds(&self, snap: WindowSnap) -> Rect {
        let work = self.work_area();
        let (min_w, min_h) = (self.min_window_width_px(), self.min_window_height_px());
        let desk_w = work.w.max(min_w);
        let work_h = work.h.max(min_h);
        let half_w = (desk_w / 2).max(min_w);
        let right_w = desk_w.saturating_sub(half_w).max(min_w);
        let right_x = work.x + desk_w.saturating_sub(right_w) as i32;
        let half_h = (work_h / 2).max(min_h);
        let bot_h = work_h.saturating_sub(half_h).max(min_h);
        let bot_y = work.y + work_h.saturating_sub(bot_h) as i32;
        match snap {
            WindowSnap::Left => Rect::new(work.x, work.y, half_w, work_h),
            WindowSnap::Right => Rect::new(right_x, work.y, right_w, work_h),
            WindowSnap::Maximize | WindowSnap::Restore => Rect::new(work.x, work.y, desk_w, work_h),
            WindowSnap::TopLeft => Rect::new(work.x, work.y, half_w, half_h),
            WindowSnap::TopRight => Rect::new(right_x, work.y, right_w, half_h),
            WindowSnap::BottomLeft => Rect::new(work.x, bot_y, half_w, bot_h),
            WindowSnap::BottomRight => Rect::new(right_x, bot_y, right_w, bot_h),
        }
    }

    /// Returns the currently active visible window ID on the active workspace, if any.
    pub fn active_window_id(&self) -> Option<WindowId> {
        self.windows
            .iter()
            .rev()
            .find(|w| w.visible && w.active && w.workspace == self.active_workspace)
            .map(|w| w.id)
    }

    /// Opens a new top-most active window owned by `owner_pid`.
    pub fn open_window(
        &mut self,
        owner_pid: u64,
        title: String,
        bounds: Rect,
    ) -> Result<WindowId, UiError> {
        self.open_window_with_flags(owner_pid, title, bounds.x, bounds.y, bounds.w, bounds.h, 0)
    }

    /// Opens a new window owned by `owner_pid` with `WIN_FLAG_*` placement/style flags.
    #[allow(clippy::too_many_arguments)]
    pub fn open_window_with_flags(
        &mut self,
        owner_pid: u64,
        title: String,
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        flags: u8,
    ) -> Result<WindowId, UiError> {
        if self.windows.len() >= MAX_WINDOWS {
            return Err(UiError::TooManyWindows);
        }
        let mut bounds = resolve_window_bounds(self.width(), self.height(), x, y, w, h, flags);
        validate_window_bounds_with_flags(bounds, flags)?;
        let normal_decorated = (flags
            & (WIN_FLAG_FULLSCREEN | WIN_FLAG_CENTERED | WIN_FLAG_OVERLAY | WIN_FLAG_FRAMELESS))
            == 0;
        if normal_decorated {
            let work = self.work_area();
            if self.width() >= 800 && self.height() >= 600 {
                bounds = clamp_normal_window_bounds(bounds, work);
            }
            bounds = cascade_window_bounds(bounds, &self.windows, self.active_workspace, work);
        }

        let id = self.next_window_id;
        self.next_window_id = self
            .next_window_id
            .checked_add(1)
            .ok_or(UiError::TooManyWindows)?;

        let mut deactivated: Vec<(Rect, u8)> = Vec::new();
        for existing in &mut self.windows {
            if existing.active {
                existing.active = false;
                deactivated.push((existing.bounds, existing.flags));
            }
        }
        for (old_b, old_f) in deactivated {
            self.mark_window_dirty(old_b, old_f);
        }

        let client_rect = chrome::v5_client_rect(bounds, flags, self.chrome_scale_pct());
        let tree = SemanticTree::for_window(title.clone(), client_rect);
        let win = Window {
            id,
            owner_pid,
            title,
            bounds,
            visible: true,
            active: true,
            workspace: self.active_workspace,
            restore_bounds: None,
            flags,
            tree,
            client_surface: None,
        };
        insert_window_z_order(&mut self.windows, win);
        if let Some(idx) = self.windows.iter().position(|w| w.id == id) {
            let exact_client = self.window_client_rect(&self.windows[idx]);
            let root_id = self.windows[idx].tree.root;
            if let Some(root_node) = self.windows[idx].tree.get_mut(root_id) {
                root_node.bounds = Rect::new(0, 0, exact_client.w, exact_client.h);
            }
        }
        self.pressed_node = None;
        self.pressed_inside = false;
        self.text_caret = None;
        self.text_select_all = false;

        self.maybe_apply_workspace_tiling();
        self.on_window_opened_anim(id, bounds, flags);
        self.mark_shell_bars_dirty();
        Ok(id)
    }

    /// Promotes window `id` to the top of the z-order and marks it active.
    pub fn activate_window(&mut self, id: WindowId) -> Result<(), UiError> {
        let pos = self
            .windows
            .iter()
            .position(|w| w.id == id)
            .ok_or(UiError::WindowNotFound)?;

        let mut deactivated: Vec<(WindowId, Rect, u8)> = Vec::new();
        for existing in &mut self.windows {
            if existing.active {
                existing.active = false;
                deactivated.push((existing.id, existing.bounds, existing.flags));
            }
        }
        for (old_id, old_b, old_f) in deactivated {
            self.on_window_deactivated_anim(old_id, old_b, old_f);
        }

        let mut win = self.windows.remove(pos);
        let was_hidden = !win.visible;
        let target_ws = win.workspace;
        let switched_ws = target_ws != self.active_workspace;
        if self.pressed_node.is_some_and(|(wid, _)| wid != id) {
            self.pressed_node = None;
            self.pressed_inside = false;
        }
        if self.hovered_node.is_some_and(|(wid, _)| wid != id) {
            self.hovered_node = None;
        }
        self.sync_caret_for_active_window(Some(id));

        if switched_ws {
            self.active_workspace = target_ws;
        }
        win.visible = true;
        win.active = true;
        let bounds = win.bounds;
        let flags = win.flags;
        insert_window_z_order(&mut self.windows, win);
        if was_hidden || switched_ws {
            self.maybe_apply_workspace_tiling();
        }

        if self.pressed_node.is_some_and(|(wid, _)| wid != id) {
            self.pressed_node = None;
            self.pressed_inside = false;
        }
        if self.hovered_node.is_some_and(|(wid, _)| wid != id) {
            self.hovered_node = None;
        }
        self.sync_caret_for_active_window(Some(id));

        if switched_ws {
            self.mark_full_dirty();
        } else {
            self.on_window_activated_anim(id, was_hidden, bounds, flags);
            self.mark_shell_bars_dirty();
        }
        Ok(())
    }

    /// Minimizes window `id` (hides it while keeping its Dock/Taskbar indicator for 1-click restore).
    pub fn minimize_window(&mut self, id: WindowId) -> Result<(), UiError> {
        let Some(pos) = self.windows.iter().position(|w| w.id == id) else {
            return Err(UiError::WindowNotFound);
        };
        let old_bounds = self.windows[pos].bounds;
        let old_flags = self.windows[pos].flags;
        self.windows[pos].visible = false;
        self.windows[pos].active = false;
        if self.hovered_chrome_btn.is_some_and(|(wid, _)| wid == id) {
            self.hovered_chrome_btn = None;
        }
        if self.window_menu.is_some_and(|m| m.window_id == id) {
            self.dismiss_window_menu();
        }
        if self
            .last_titlebar_click
            .is_some_and(|(wid, _, _, _)| wid == id)
        {
            self.last_titlebar_click = None;
        }
        self.clear_interaction_for_window(id);
        self.on_window_minimized_anim(id, old_bounds, old_flags);
        let mut promoted = None;
        if let Some(next) = self
            .windows
            .iter_mut()
            .rev()
            .find(|w| w.visible && w.workspace == self.active_workspace)
        {
            next.active = true;
            promoted = Some(next.id);
            let nb = next.bounds;
            let nf = next.flags;
            self.mark_window_dirty(nb, nf);
        }
        self.sync_caret_for_active_window(promoted);
        self.maybe_apply_workspace_tiling();
        self.mark_shell_bars_dirty();
        Ok(())
    }

    /// Toggles maximized full-workspace state for window `id`, returning new bounds.
    pub fn toggle_maximize_window(&mut self, id: WindowId) -> Result<Rect, UiError> {
        let Some(pos) = self.windows.iter().position(|w| w.id == id) else {
            return Err(UiError::WindowNotFound);
        };
        let old_bounds = self.windows[pos].bounds;
        let flags = self.windows[pos].flags;
        let new_bounds = if let Some(saved) = self.windows[pos].restore_bounds.take() {
            saved
        } else {
            self.windows[pos].restore_bounds = Some(old_bounds);
            self.snap_bounds(WindowSnap::Maximize)
        };
        self.windows[pos].bounds = new_bounds;
        self.windows[pos].visible = true;
        let new_client = self.window_client_rect(&self.windows[pos]);
        let root_id = self.windows[pos].tree.root;
        if let Some(root_node) = self.windows[pos].tree.get_mut(root_id) {
            root_node.bounds = Rect::new(0, 0, new_client.w, new_client.h);
        }
        self.on_window_geom_anim(id, old_bounds, new_bounds, flags);
        self.mark_shell_bars_dirty();
        Ok(new_bounds)
    }

    /// Toggles `WIN_FLAG_ALWAYS_ON_TOP` on window `id`, reorders z-order immediately, and returns
    /// the new pinned state (`true` = always on top).
    pub fn toggle_always_on_top(&mut self, id: WindowId) -> Result<bool, UiError> {
        let pos = self
            .windows
            .iter()
            .position(|w| w.id == id)
            .ok_or(UiError::WindowNotFound)?;
        let mut win = self.windows.remove(pos);
        let now_on_top = (win.flags & WIN_FLAG_ALWAYS_ON_TOP) == 0;
        if now_on_top {
            win.flags |= WIN_FLAG_ALWAYS_ON_TOP;
        } else {
            win.flags &= !WIN_FLAG_ALWAYS_ON_TOP;
        }
        insert_window_z_order(&mut self.windows, win);
        self.mark_full_dirty();
        Ok(now_on_top)
    }

    /// Toggles `WIN_FLAG_FULLSCREEN` on window `id` (`F11`), saving/restoring bounds cleanly,
    /// updating Top Bar & Dock visibility, and returning the new outer bounds.
    pub fn toggle_fullscreen_window(&mut self, id: WindowId) -> Result<Rect, UiError> {
        let pos = self
            .windows
            .iter()
            .position(|w| w.id == id)
            .ok_or(UiError::WindowNotFound)?;
        let was_fullscreen = (self.windows[pos].flags & WIN_FLAG_FULLSCREEN) != 0;
        let old_bounds = self.windows[pos].bounds;
        let new_bounds = if was_fullscreen {
            self.windows[pos].flags &= !WIN_FLAG_FULLSCREEN;
            let saved = self
                .fullscreen_restore
                .iter()
                .position(|&(wid, _)| wid == id)
                .map(|idx| self.fullscreen_restore.remove(idx).1);
            saved
                .or_else(|| self.windows[pos].restore_bounds.take())
                .unwrap_or_else(|| self.work_area())
        } else {
            self.fullscreen_restore.retain(|&(wid, _)| wid != id);
            self.fullscreen_restore.push((id, old_bounds));
            self.windows[pos].flags |= WIN_FLAG_FULLSCREEN;
            Rect::new(0, 0, self.surface.width(), self.surface.height())
        };
        self.windows[pos].bounds = new_bounds;
        self.windows[pos].visible = true;
        let new_client = self.window_client_rect(&self.windows[pos]);
        let root_id = self.windows[pos].tree.root;
        if let Some(root_node) = self.windows[pos].tree.get_mut(root_id) {
            root_node.bounds = Rect::new(0, 0, new_client.w, new_client.h);
        }
        self.hovered_chrome_btn = None;
        self.hovered_dock_idx = None;
        self.dock_edge_reveal = false;
        self.mark_full_dirty();
        Ok(new_bounds)
    }

    /// Toggles Show Desktop (`Super+D`): minimizes all visible non-overlay windows on the active
    /// workspace and remembers them; calling again restores those windows and re-activates the top one.
    ///
    /// Returns `true` when windows were minimized to show the desktop, or `false` when restored
    /// (or when there was nothing to toggle).
    pub fn toggle_show_desktop(&mut self) -> bool {
        let visible_ids: Vec<WindowId> = self
            .windows
            .iter()
            .filter(|w| {
                w.visible
                    && w.workspace == self.active_workspace
                    && (w.flags & WIN_FLAG_OVERLAY) == 0
            })
            .map(|w| w.id)
            .collect();
        if !visible_ids.is_empty() {
            self.show_desktop_restore = visible_ids;
            for w in &mut self.windows {
                if self.show_desktop_restore.contains(&w.id) {
                    w.visible = false;
                    w.active = false;
                }
            }
            self.hovered_chrome_btn = None;
            self.hovered_node = None;
            self.pressed_node = None;
            self.pressed_inside = false;
            self.last_client_click = None;
            self.text_caret = None;
            self.text_select_all = false;
            self.dismiss_window_menu();
            self.mark_full_dirty();
            true
        } else if !self.show_desktop_restore.is_empty() {
            let restore = core::mem::take(&mut self.show_desktop_restore);
            let mut last_restored: Option<WindowId> = None;
            for wid in restore {
                if let Some(w) = self
                    .windows
                    .iter_mut()
                    .find(|w| w.id == wid && w.workspace == self.active_workspace)
                {
                    w.visible = true;
                    last_restored = Some(wid);
                }
            }
            if let Some(top_id) = last_restored {
                for w in &mut self.windows {
                    w.active = w.id == top_id;
                }
            }
            self.maybe_apply_workspace_tiling();
            self.mark_full_dirty();
            false
        } else {
            false
        }
    }

    pub(super) fn window_client_rect_scaled(&self, id: WindowId, bounds: Rect) -> Rect {
        if let Some(win) = self.window(id) {
            if win.bounds == bounds {
                return self.window_client_rect(win);
            }
            return chrome::v5_client_rect(bounds, win.flags, self.chrome_scale_pct());
        }
        chrome::v5_client_rect(bounds, 0, self.chrome_scale_pct())
    }

    pub(super) fn clear_interaction_for_window(&mut self, id: WindowId) {
        if self.hovered_node.is_some_and(|(wid, _)| wid == id) {
            self.hovered_node = None;
        }
        if self.pressed_node.is_some_and(|(wid, _)| wid == id) {
            self.pressed_node = None;
            self.pressed_inside = false;
        }
        if self
            .last_client_click
            .is_some_and(|(wid, _, _, _, _, _)| wid == id)
        {
            self.last_client_click = None;
        }
        if self.text_caret.is_some_and(|(wid, _, _)| wid == id) {
            self.text_caret = None;
            self.text_select_all = false;
        }
    }

    pub(super) fn sync_caret_for_active_window(&mut self, active_id: Option<WindowId>) {
        let Some(wid) = active_id else {
            self.text_caret = None;
            self.text_select_all = false;
            return;
        };
        let focused_input = self.window(wid).and_then(|w| {
            let fid = w.tree.focused_node()?;
            w.tree
                .get(fid)
                .filter(|n| n.role == Role::TextInput)
                .map(|n| (fid, n.value.chars().count()))
        });
        if let Some((fid, len)) = focused_input {
            if let Some((cw, cn, pos)) = self.text_caret
                && cw == wid
                && cn == fid
            {
                self.text_caret = Some((wid, fid, pos.min(len)));
            } else {
                self.text_caret = Some((wid, fid, len));
                self.text_select_all = false;
                self.caret_blink_epoch_ms = self.clock_ms;
            }
        } else {
            self.text_caret = None;
            self.text_select_all = false;
        }
    }

    pub(super) fn emit_window_resize_outcomes(
        &self,
        id: WindowId,
        bounds: Rect,
        outcomes: &mut Vec<DesktopOutcome>,
    ) {
        let client = self.window_client_rect_scaled(id, bounds);
        outcomes.push(DesktopOutcome::WindowResized {
            id,
            w: bounds.w,
            h: bounds.h,
        });
        outcomes.push(DesktopOutcome::Action(ActionEvent {
            window_id: id,
            node_id: 0,
            action: String::from("resize"),
            arg: format!("{}x{}", client.w, client.h),
        }));
    }

    /// Snaps window `id` to half-screen, quadrant, maximized workspace, or restores pre-snap bounds.
    pub fn snap_window(&mut self, id: WindowId, snap: WindowSnap) -> Result<Rect, UiError> {
        let Some(pos) = self.windows.iter().position(|w| w.id == id) else {
            return Err(UiError::WindowNotFound);
        };
        let old_bounds = self.windows[pos].bounds;
        let flags = self.windows[pos].flags;
        let new_bounds = match snap {
            WindowSnap::Restore => {
                if let Some(saved) = self.windows[pos].restore_bounds.take() {
                    saved
                } else {
                    old_bounds
                }
            }
            other => {
                if self.windows[pos].restore_bounds.is_none() {
                    self.windows[pos].restore_bounds = Some(old_bounds);
                }
                self.snap_bounds(other)
            }
        };

        self.windows[pos].bounds = new_bounds;
        self.windows[pos].visible = true;
        let new_client = self.window_client_rect(&self.windows[pos]);
        let root_id = self.windows[pos].tree.root;
        if let Some(root_node) = self.windows[pos].tree.get_mut(root_id) {
            root_node.bounds = Rect::new(0, 0, new_client.w, new_client.h);
        }
        self.on_window_geom_anim(id, old_bounds, new_bounds, flags);
        self.mark_shell_bars_dirty();
        Ok(new_bounds)
    }

    /// Cycles active focus across open visible windows (`Alt+Tab`).
    pub fn cycle_window_focus(&mut self) -> Option<WindowId> {
        let visible_ids: Vec<WindowId> = self
            .windows
            .iter()
            .filter(|w| w.visible)
            .map(|w| w.id)
            .collect();
        if visible_ids.len() < 2 {
            return visible_ids.first().copied();
        }
        let target = visible_ids[0];
        let _ = self.activate_window(target);
        Some(target)
    }

    /// Closes window `id` and promotes the top-most remaining visible window to active.
    pub fn close_window(&mut self, id: WindowId) -> Result<(), UiError> {
        let pos = self
            .windows
            .iter()
            .position(|w| w.id == id)
            .ok_or(UiError::WindowNotFound)?;
        let removed = self.windows.remove(pos);
        if matches!(
            &self.drag,
            Some(
                DragMode::Move { id: drag_id, .. }
                    | DragMode::Resize { id: drag_id, .. }
                    | DragMode::CanvasSelect { id: drag_id, .. }
                    | DragMode::FileDrop {
                        source_win: drag_id,
                        ..
                    }
            ) if *drag_id == id
        ) {
            self.drag = None;
            self.snap_preview = None;
        }
        if self.hovered_chrome_btn.is_some_and(|(wid, _)| wid == id) {
            self.hovered_chrome_btn = None;
        }
        if self.window_menu.is_some_and(|m| m.window_id == id) {
            self.dismiss_window_menu();
        }
        if self
            .last_titlebar_click
            .is_some_and(|(wid, _, _, _)| wid == id)
        {
            self.last_titlebar_click = None;
        }
        self.clear_interaction_for_window(id);
        self.show_desktop_restore.retain(|&wid| wid != id);
        self.fullscreen_restore.retain(|&(wid, _)| wid != id);
        self.opaque_clients.retain(|&wid| wid != id);
        self.m92.window_snaps.retain(|&(wid, _)| wid != id);
        self.paired_resize_partners.retain(|&wid| wid != id);
        if self.m92.overview_hover_win == Some(id) {
            self.m92.overview_hover_win = None;
        }
        if self.m92.overview_drag.is_some_and(|d| d.win_id == id) {
            self.m92.overview_drag = None;
        }
        if self.m92.snap_picker_win == Some(id) {
            self.m92.snap_picker_win = None;
        }
        if let Some(ref mut assist) = self.m92.snap_assist {
            assist.candidates.retain(|&wid| wid != id);
            if assist.anchor_win == id || assist.candidates.is_empty() {
                self.m92.snap_assist = None;
            }
        }
        self.on_window_closed_cleanup(id, removed.bounds, removed.flags);

        let mut promoted = None;
        let next_active_rect = if removed.active {
            self.windows
                .iter_mut()
                .rev()
                .find(|w| w.visible && w.workspace == self.active_workspace)
                .map(|next_active| {
                    next_active.active = true;
                    promoted = Some(next_active.id);
                    (next_active.bounds, next_active.flags)
                })
        } else {
            None
        };
        if let Some((bounds, flags)) = next_active_rect {
            self.mark_window_dirty(bounds, flags);
        }
        if removed.active {
            self.sync_caret_for_active_window(promoted);
        }

        self.maybe_apply_workspace_tiling();
        self.mark_shell_bars_dirty();
        Ok(())
    }

    /// Moves window `id` to `(x, y)`, clamping so its title bar stays reachable on screen.
    pub fn move_window(&mut self, id: WindowId, x: i32, y: i32) -> Result<(), UiError> {
        let pos = self
            .windows
            .iter()
            .position(|w| w.id == id)
            .ok_or(UiError::WindowNotFound)?;
        let was_docked = self.top_bar_is_docked();
        let was_dock_hidden = self.dock_is_hidden();
        let work = self.work_area();
        let old_bounds = self.windows[pos].bounds;
        let flags = self.windows[pos].flags;
        let keep_x = 120u32.min(old_bounds.w).min(self.surface.width());
        let max_x = self.surface.width().saturating_sub(keep_x) as i32;
        let keep_y =
            super::shell_theme::dp(WindowChrome::V5_TITLE_BAR_HEIGHT, self.chrome_scale_pct())
                .max(40)
                .min(work.h.max(1)) as i32;
        let max_y = work.bottom().saturating_sub(keep_y).max(work.y);
        let min_y = work.y.min(old_bounds.y);
        let clamped_x = x.clamp(0, max_x);
        let clamped_y = y.clamp(min_y, max_y);
        if old_bounds.x == clamped_x && old_bounds.y == clamped_y {
            return Ok(());
        }
        self.windows[pos].bounds.x = clamped_x;
        self.windows[pos].bounds.y = clamped_y;
        let new_bounds = self.windows[pos].bounds;
        self.on_window_direct_geom(id, old_bounds, new_bounds, flags);
        if self.top_bar_is_docked() != was_docked || self.dock_is_hidden() != was_dock_hidden {
            self.mark_shell_bars_dirty();
        }
        Ok(())
    }

    /// Resizes window `id` to `(w, h)`, clamping to minimum chrome bounds and [`Self::work_area`].
    pub fn resize_window(&mut self, id: WindowId, w: u32, h: u32) -> Result<Rect, UiError> {
        let pos = self
            .windows
            .iter()
            .position(|w| w.id == id)
            .ok_or(UiError::WindowNotFound)?;
        let old_bounds = self.windows[pos].bounds;
        let work = self.work_area();
        let desktop_w = self.width();
        let origin_x = old_bounds.x.max(0) as u32;
        let origin_y = old_bounds.y.max(0) as u32;
        let usable_bottom = work.bottom().max(0) as u32;

        let min_w = self.min_window_width_px().min(desktop_w);
        let max_w = desktop_w.saturating_sub(origin_x).clamp(min_w, desktop_w);
        let min_h = self.min_window_height_px().min(usable_bottom);
        let max_h = usable_bottom
            .saturating_sub(origin_y)
            .clamp(min_h, usable_bottom);

        let clamped_w = w.clamp(min_w, max_w);
        let clamped_h = h.clamp(min_h, max_h);
        self.resize_window_bounds(
            id,
            Rect::new(old_bounds.x, old_bounds.y, clamped_w, clamped_h),
        )
    }

    pub(super) fn resize_window_bounds(
        &mut self,
        id: WindowId,
        new_bounds: Rect,
    ) -> Result<Rect, UiError> {
        let pos = self
            .windows
            .iter()
            .position(|w| w.id == id)
            .ok_or(UiError::WindowNotFound)?;
        let was_docked = self.top_bar_is_docked();
        let was_dock_hidden = self.dock_is_hidden();
        let old_bounds = self.windows[pos].bounds;
        let flags = self.windows[pos].flags;
        self.windows[pos].bounds = new_bounds;
        let new_client = self.window_client_rect(&self.windows[pos]);
        let root_id = self.windows[pos].tree.root;
        if let Some(root_node) = self.windows[pos].tree.get_mut(root_id) {
            root_node.bounds = Rect::new(0, 0, new_client.w, new_client.h);
        }

        self.on_window_direct_geom(id, old_bounds, new_bounds, flags);
        if self.top_bar_is_docked() != was_docked || self.dock_is_hidden() != was_dock_hidden {
            self.mark_shell_bars_dirty();
        }
        Ok(new_bounds)
    }

    /// Toggles a window's visibility, updating active window promotion and damage.
    pub fn set_window_visible(&mut self, id: WindowId, visible: bool) -> Result<(), UiError> {
        let pos = self
            .windows
            .iter()
            .position(|w| w.id == id)
            .ok_or(UiError::WindowNotFound)?;
        let was_active = self.windows[pos].active;
        let bounds = self.windows[pos].bounds;
        let flags = self.windows[pos].flags;
        self.windows[pos].visible = visible;
        if !visible {
            self.windows[pos].active = false;
            self.clear_interaction_for_window(id);
            let mut promoted = None;
            let next_active_rect = if was_active {
                self.windows
                    .iter_mut()
                    .rev()
                    .find(|w| w.visible && w.workspace == self.active_workspace)
                    .map(|next_active| {
                        next_active.active = true;
                        promoted = Some(next_active.id);
                        (next_active.bounds, next_active.flags)
                    })
            } else {
                None
            };
            if let Some((next_bounds, next_flags)) = next_active_rect {
                self.mark_window_dirty(next_bounds, next_flags);
            }
            if was_active {
                self.sync_caret_for_active_window(promoted);
            }
        } else if self.active_window_id().is_none() {
            self.windows[pos].active = true;
            self.sync_caret_for_active_window(Some(id));
        }
        self.maybe_apply_workspace_tiling();
        self.mark_window_dirty(bounds, flags);
        self.mark_shell_bars_dirty();
        Ok(())
    }

    /// Lists all open windows from bottom-most (`z_order = 0`) to top-most.
    pub fn list_windows(&self) -> Vec<WindowSummary> {
        self.windows
            .iter()
            .enumerate()
            .map(|(z_order, w)| WindowSummary {
                id: w.id,
                owner_pid: w.owner_pid,
                title: w.title.clone(),
                bounds: w.bounds,
                visible: w.visible && w.workspace == self.active_workspace,
                active: w.active && w.workspace == self.active_workspace,
                workspace: w.workspace,
                z_order,
            })
            .collect()
    }

    /// Returns an immutable reference to window `id`.
    pub fn window(&self, id: WindowId) -> Option<&Window> {
        self.windows.iter().find(|w| w.id == id)
    }

    /// Replaces the [`SemanticTree`] of window `id` and marks it dirty.
    pub fn set_window_tree(&mut self, id: WindowId, tree: SemanticTree) -> Result<(), UiError> {
        let pos = self
            .windows
            .iter()
            .position(|w| w.id == id)
            .ok_or(UiError::WindowNotFound)?;
        let old_focused_val = self.windows[pos].tree.focused_node().and_then(|fid| {
            self.windows[pos]
                .tree
                .get(fid)
                .filter(|n| n.role == Role::TextInput)
                .map(|n| (fid, n.value.clone()))
        });
        let new_focused_val = tree.focused_node().and_then(|fid| {
            tree.get(fid)
                .filter(|n| n.role == Role::TextInput)
                .map(|n| (fid, n.value.clone()))
        });
        self.windows[pos].tree = tree;
        let dirty = if self.windows[pos].client_surface.is_some() {
            self.window_client_rect(&self.windows[pos])
        } else {
            self.windows[pos].bounds
        };

        if let Some((hwid, hnid)) = self.hovered_node
            && hwid == id
            && self.windows[pos]
                .tree
                .get(hnid)
                .is_none_or(|n| n.is_disabled())
        {
            self.hovered_node = None;
        }
        if let Some((pwid, pnid)) = self.pressed_node
            && pwid == id
            && self.windows[pos]
                .tree
                .get(pnid)
                .is_none_or(|n| n.is_disabled())
        {
            self.pressed_node = None;
            self.pressed_inside = false;
        }

        if let Some((fid, new_val)) = new_focused_val {
            let char_len = new_val.chars().count();
            let same_val = old_focused_val
                .as_ref()
                .is_some_and(|(oid, ov)| *oid == fid && *ov == new_val);
            if same_val
                && let Some((cw, cn, pos_idx)) = self.text_caret
                && cw == id
                && cn == fid
            {
                self.text_caret = Some((id, fid, pos_idx.min(char_len)));
            } else if self.windows[pos].active || self.text_caret.is_some_and(|(w, _, _)| w == id) {
                self.text_caret = Some((id, fid, char_len));
                self.text_select_all = false;
                self.caret_blink_epoch_ms = self.clock_ms;
            }
        } else if self.text_caret.is_some_and(|(w, _, _)| w == id) {
            self.text_caret = None;
            self.text_select_all = false;
        }

        self.mark_clamped_dirty(dirty);
        Ok(())
    }

    /// Takes the existing pre-rendered client pixel surface for window `id` so callers
    /// can reuse its backing allocation across scene redraws without reallocating.
    pub fn take_window_surface(&mut self, id: WindowId) -> Option<Surface> {
        self.set_client_opaque_flag(id, false);
        self.windows
            .iter_mut()
            .find(|w| w.id == id)
            .and_then(|w| w.client_surface.take())
    }

    /// Supplies or replaces the pre-rendered client pixel surface for window `id`.
    pub fn set_window_surface(&mut self, id: WindowId, surface: Surface) -> Result<(), UiError> {
        let opaque = crate::draw::span_all_opaque(surface.pixels());
        let pos = self
            .windows
            .iter()
            .position(|w| w.id == id)
            .ok_or(UiError::WindowNotFound)?;
        let same_size = self.windows[pos]
            .client_surface
            .as_ref()
            .is_some_and(|s| s.width() == surface.width() && s.height() == surface.height());
        self.windows[pos].client_surface = Some(surface);
        let dirty = if same_size {
            self.window_client_rect(&self.windows[pos])
        } else {
            self.windows[pos].bounds
        };
        self.set_client_opaque_flag(id, opaque);
        self.mark_clamped_dirty(dirty);
        Ok(())
    }

    /// Zero-copy presentation of raw little-endian `0xAARRGGBB` bytes directly into `window_id`'s
    /// client surface without allocating an intermediate `Vec<u32>` pixel copy.
    #[allow(clippy::too_many_arguments)]
    pub fn present_surface_zero_copy(
        &mut self,
        window_id: WindowId,
        raw: &[u8],
        width: u32,
        height: u32,
        stride_pixels: u32,
        scale: u32,
    ) -> Result<usize, UiError> {
        let pos = self
            .windows
            .iter()
            .position(|w| w.id == window_id)
            .ok_or(UiError::WindowNotFound)?;
        let client_rect = self.window_client_rect(&self.windows[pos]);
        if client_rect.is_empty() || width == 0 || height == 0 || stride_pixels < width {
            return Err(UiError::InvalidGeometry);
        }
        let required = (stride_pixels as usize)
            .checked_mul(height as usize)
            .and_then(|px| px.checked_mul(4))
            .ok_or(UiError::OutOfBounds)?;
        if raw.len() < required {
            return Err(UiError::OutOfBounds);
        }
        let bg = Color::from_argb_u32(0xFF14_1922);
        let reuse = self.windows[pos]
            .client_surface
            .as_ref()
            .is_some_and(|s| s.width() == client_rect.w && s.height() == client_rect.h);
        if !reuse {
            self.windows[pos].client_surface = Some(Surface::new(client_rect.w, client_rect.h, bg));
        } else if let Some(ref mut s) = self.windows[pos].client_surface {
            s.clear(bg);
        }
        let factor = if scale <= 1 { 1 } else { scale.min(4) } as usize;
        let row_stride_bytes = (stride_pixels as usize) * 4;
        let (surf_w, surf_h) = (client_rect.w as usize, client_rect.h as usize);
        if let Some(ref mut surf) = self.windows[pos].client_surface {
            let dst = surf.pixels_mut();
            for sy in 0..(height as usize) {
                let dy_base = sy.saturating_mul(factor);
                if dy_base >= surf_h {
                    break;
                }
                let max_fy = factor.min(surf_h - dy_base);
                let src_row_off = sy * row_stride_bytes;
                for sx in 0..(width as usize) {
                    let dx_base = sx.saturating_mul(factor);
                    if dx_base >= surf_w {
                        break;
                    }
                    let off = src_row_off + sx * 4;
                    let argb =
                        u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
                    let alpha = (argb >> 24) & 0xFF;
                    if alpha == 0 {
                        continue;
                    }
                    let max_fx = factor.min(surf_w - dx_base);
                    let src_c = Color::from_argb_u32(argb);
                    for fy in 0..max_fy {
                        let dst_row = (dy_base + fy) * surf_w + dx_base;
                        for fx in 0..max_fx {
                            let idx = dst_row + fx;
                            dst[idx] = if alpha == 255 {
                                argb
                            } else {
                                src_c
                                    .blend_over(Color::from_argb_u32(dst[idx]))
                                    .to_argb_u32()
                            };
                        }
                    }
                }
            }
        }
        self.set_client_opaque_flag(window_id, true);
        let dirty = if reuse {
            client_rect
        } else {
            self.windows[pos].bounds
        };
        self.mark_clamped_dirty(dirty);
        Ok((width as usize).saturating_mul(height as usize))
    }

    /// Advances keyboard focus to the next focusable node inside `window_id`.
    pub fn focus_next(&mut self, window_id: WindowId) -> Result<Option<NodeId>, UiError> {
        let win = self
            .windows
            .iter_mut()
            .find(|w| w.id == window_id)
            .ok_or(UiError::WindowNotFound)?;
        let focused = win.tree.focus_next();
        let bounds = win.bounds;
        if let Some(fid) = focused {
            self.sync_caret_to_end(window_id, fid);
            self.mark_clamped_dirty(bounds);
        }
        Ok(focused)
    }

    /// Dispatches a semantic action (`"focus"`, `"click"`, `"set_value"`, `"submit"`) on a
    /// node inside `window_id`, mutating native state and returning the recorded [`ActionEvent`].
    pub fn dispatch_action(
        &mut self,
        window_id: WindowId,
        node_id: NodeId,
        action: &str,
        arg: &str,
    ) -> Result<ActionEvent, UiError> {
        let pos = self
            .windows
            .iter()
            .position(|w| w.id == window_id)
            .ok_or(UiError::WindowNotFound)?;
        let node = self.windows[pos]
            .tree
            .get(node_id)
            .ok_or(UiError::NodeNotFound)?;
        if node.is_disabled() {
            return Err(UiError::UnsupportedAction);
        }

        let explicit = node.actions.iter().any(|a| a == action);
        let use_role_defaults = node.actions.is_empty();
        let role = node.role;
        let focusable = node.is_focusable();

        match action {
            "focus" => {
                if !focusable {
                    return Err(UiError::UnsupportedAction);
                }
                self.windows[pos].tree.set_focus(node_id);
                self.sync_caret_to_end(window_id, node_id);
            }
            "click" => {
                let allowed =
                    explicit || (use_role_defaults && matches!(role, Role::Button | Role::Link));
                if !allowed {
                    return Err(UiError::UnsupportedAction);
                }
                if focusable {
                    self.windows[pos].tree.set_focus(node_id);
                    self.sync_caret_to_end(window_id, node_id);
                }
            }
            "set_value" => {
                let allowed = explicit || (use_role_defaults && role == Role::TextInput);
                if !allowed {
                    return Err(UiError::UnsupportedAction);
                }
                if focusable {
                    self.windows[pos].tree.set_focus(node_id);
                }
                if let Some(target) = self.windows[pos].tree.get_mut(node_id) {
                    target.value = String::from(arg);
                }
                self.sync_caret_to_end(window_id, node_id);
            }
            "submit" => {
                let allowed = explicit
                    || (use_role_defaults
                        && matches!(role, Role::Form | Role::Button | Role::TextInput));
                if !allowed {
                    return Err(UiError::UnsupportedAction);
                }
                if focusable {
                    self.windows[pos].tree.set_focus(node_id);
                    self.sync_caret_to_end(window_id, node_id);
                }
            }
            _ => return Err(UiError::UnsupportedAction),
        }

        let dirty = if self.windows[pos].client_surface.is_some() {
            self.window_client_rect(&self.windows[pos])
        } else {
            self.windows[pos].bounds
        };
        self.mark_clamped_dirty(dirty);

        Ok(ActionEvent {
            window_id,
            node_id,
            action: String::from(action),
            arg: String::from(arg),
        })
    }
}
