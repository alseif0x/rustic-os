// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5.2 titlebar right-click Window Context Menu (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Provides a frosted floating menu anchored inside `work_area()` with quick window management
//! actions: Minimize, Maximize/Restore, Snap Left, Snap Right, Always on Top (with active dot),
//! inline `[W1][W2][W3][W4]` workspace mover, and crimson-highlighted Close (`Alt+F4`).

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::color::Color;
use crate::draw::{fill_circle, fill_rounded_rect_clipped, stroke_rounded_rect};
use crate::glyph_atlas::{FontFamily, FontWeight};
use crate::semantic::WindowId;
use crate::shadow::ShadowElevation;
use crate::surface::Rect;

use super::render::{draw_frosted_card_clipped, draw_vcentered_clipped};
use super::shell_bar::is_window_maximized;
use super::shell_theme::dp;
use super::{
    ActionEvent, Desktop, DesktopOutcome, WIN_FLAG_ALWAYS_ON_TOP, WORKSPACE_COUNT, WindowSnap,
};

const WIN_MENU_W_DP: u32 = 232;
const WIN_MENU_ROW_H_DP: u32 = 28;
const WIN_MENU_PAD_DP: u32 = 6;
const WIN_MENU_SEP_H_DP: u32 = 7;

/// Interactive action inside a right-clicked Dock tile context menu.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DockMenuAction {
    Focus,
    NewWindow,
    Close,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DockContextMenu {
    pub(super) rect: Rect,
    pub(super) scale_pct: u32,
    pub(super) launch_id: String,
    pub(super) target_win: Option<WindowId>,
    pub(super) pinned_idx: Option<usize>,
    pub(super) actions: Vec<DockMenuAction>,
}

const DOCK_MENU_W_DP: u32 = 168;

impl DockContextMenu {
    pub(super) fn anchored(
        tile: Rect,
        launch_id: String,
        target_win: Option<WindowId>,
        pinned_idx: Option<usize>,
        desk_w: u32,
        desk_h: u32,
        scale_pct: u32,
    ) -> Self {
        let mut actions = Vec::with_capacity(3);
        if target_win.is_some() {
            actions.push(DockMenuAction::Focus);
        }
        if !launch_id.is_empty() {
            actions.push(DockMenuAction::NewWindow);
        }
        if target_win.is_some() {
            actions.push(DockMenuAction::Close);
        }
        let w = dp(DOCK_MENU_W_DP, scale_pct).min(desk_w.saturating_sub(12).max(110));
        let pad = dp(WIN_MENU_PAD_DP, scale_pct);
        let row_h = dp(WIN_MENU_ROW_H_DP, scale_pct);
        let total_h = pad * 2 + row_h * (actions.len().max(1) as u32);
        let margin = dp(6, scale_pct) as i32;
        let center_x = tile.x + (tile.w / 2) as i32;
        let max_x = (desk_w as i32)
            .saturating_sub(w as i32 + margin)
            .max(margin);
        let x = (center_x - (w as i32 / 2)).clamp(margin, max_x);
        let y = tile
            .y
            .saturating_sub(total_h as i32 + dp(8, scale_pct) as i32)
            .clamp(
                margin,
                (desk_h as i32)
                    .saturating_sub(total_h as i32 + margin)
                    .max(margin),
            );
        Self {
            rect: Rect::new(x, y, w, total_h),
            scale_pct,
            launch_id,
            target_win,
            pinned_idx,
            actions,
        }
    }

    pub(super) fn row_rect(&self, idx: usize) -> Rect {
        let pad = dp(WIN_MENU_PAD_DP, self.scale_pct);
        let row_h = dp(WIN_MENU_ROW_H_DP, self.scale_pct);
        let y = self.rect.y + pad as i32 + (idx as i32) * (row_h as i32);
        Rect::new(
            self.rect.x + pad as i32,
            y,
            self.rect.w.saturating_sub(pad * 2),
            row_h,
        )
    }

    pub(super) fn action_rect(&self, action: DockMenuAction) -> Option<Rect> {
        let pos = self.actions.iter().position(|&a| a == action)?;
        Some(self.row_rect(pos))
    }

    pub(super) fn hit_action(&self, px: i32, py: i32) -> Option<DockMenuAction> {
        if !self.rect.contains_point(px, py) {
            return None;
        }
        for (idx, &act) in self.actions.iter().enumerate() {
            if self.row_rect(idx).contains_point(px, py) {
                return Some(act);
            }
        }
        None
    }
}

/// Interactive action inside a decorated window's titlebar right-click context menu.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WindowMenuAction {
    Minimize,
    MaximizeOrRestore,
    SnapLeft,
    SnapRight,
    AlwaysOnTop,
    MoveToWorkspace(u8),
    Close,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct WindowContextMenu {
    pub(super) window_id: WindowId,
    pub(super) rect: Rect,
    pub(super) scale_pct: u32,
}

impl WindowContextMenu {
    pub(super) fn at(window_id: WindowId, px: i32, py: i32, work: Rect, scale_pct: u32) -> Self {
        let w = dp(WIN_MENU_W_DP, scale_pct).min(work.w.saturating_sub(8).max(120));
        let pad = dp(WIN_MENU_PAD_DP, scale_pct);
        let row_h = dp(WIN_MENU_ROW_H_DP, scale_pct);
        let sep_h = dp(WIN_MENU_SEP_H_DP, scale_pct);
        let total_h = pad * 2 + row_h * 7 + sep_h * 2;
        let margin = dp(4, scale_pct) as i32;
        let min_x = work.x + margin;
        let min_y = work.y + margin;
        let max_x = work.right().saturating_sub(w as i32 + margin).max(min_x);
        let max_y = work
            .bottom()
            .saturating_sub(total_h as i32 + margin)
            .max(min_y);
        let x = px.clamp(min_x, max_x);
        let y = py.clamp(min_y, max_y);
        Self {
            window_id,
            rect: Rect::new(x, y, w, total_h),
            scale_pct,
        }
    }

    fn row_rect(&self, slot: usize) -> Rect {
        let pad = dp(WIN_MENU_PAD_DP, self.scale_pct);
        let row_h = dp(WIN_MENU_ROW_H_DP, self.scale_pct);
        let sep_h = dp(WIN_MENU_SEP_H_DP, self.scale_pct);
        let seps = match slot {
            0..=4 => 0,
            5 => 1,
            _ => 2,
        };
        let y = self.rect.y + pad as i32 + (slot as i32) * (row_h as i32) + seps * (sep_h as i32);
        Rect::new(
            self.rect.x + pad as i32,
            y,
            self.rect.w.saturating_sub(pad * 2),
            row_h,
        )
    }

    fn sep_y(&self, after_slot: usize) -> i32 {
        let r = self.row_rect(after_slot);
        let sep_h = dp(WIN_MENU_SEP_H_DP, self.scale_pct);
        r.bottom() + (sep_h / 2) as i32
    }

    fn workspace_pill_rects(&self) -> [Rect; WORKSPACE_COUNT as usize] {
        let row = self.row_rect(5);
        let gap = dp(4, self.scale_pct);
        let pill_h = dp(20, self.scale_pct).min(row.h.saturating_sub(4).max(12));
        let py = row.y + (row.h.saturating_sub(pill_h) / 2) as i32;
        let count = WORKSPACE_COUNT as u32;
        let desired_w = dp(32, self.scale_pct);
        let right_pad = dp(4, self.scale_pct);
        let max_pill_w = row
            .w
            .saturating_sub(dp(64, self.scale_pct) + gap * (count - 1) + right_pad)
            / count;
        let pill_w = desired_w.min(max_pill_w).max(18);
        let group_w = pill_w * count + gap * (count - 1);
        let start_x = row.right() - right_pad as i32 - group_w as i32;
        let mut out = [Rect::default(); WORKSPACE_COUNT as usize];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = Rect::new(
                start_x + (i as i32) * (pill_w + gap) as i32,
                py,
                pill_w,
                pill_h,
            );
        }
        out
    }

    pub(super) fn action_rect(&self, action: WindowMenuAction) -> Rect {
        match action {
            WindowMenuAction::Minimize => self.row_rect(0),
            WindowMenuAction::MaximizeOrRestore => self.row_rect(1),
            WindowMenuAction::SnapLeft => self.row_rect(2),
            WindowMenuAction::SnapRight => self.row_rect(3),
            WindowMenuAction::AlwaysOnTop => self.row_rect(4),
            WindowMenuAction::MoveToWorkspace(ws) => {
                let idx = (ws as usize).min(WORKSPACE_COUNT as usize - 1);
                self.workspace_pill_rects()[idx]
            }
            WindowMenuAction::Close => self.row_rect(6),
        }
    }

    pub(super) fn hit_action(&self, px: i32, py: i32) -> Option<WindowMenuAction> {
        if !self.rect.contains_point(px, py) {
            return None;
        }
        const SIMPLE: [(usize, WindowMenuAction); 6] = [
            (0, WindowMenuAction::Minimize),
            (1, WindowMenuAction::MaximizeOrRestore),
            (2, WindowMenuAction::SnapLeft),
            (3, WindowMenuAction::SnapRight),
            (4, WindowMenuAction::AlwaysOnTop),
            (6, WindowMenuAction::Close),
        ];
        for (slot, action) in SIMPLE {
            if self.row_rect(slot).contains_point(px, py) {
                return Some(action);
            }
        }
        for (ws, pill) in self.workspace_pill_rects().into_iter().enumerate() {
            if pill.contains_point(px, py) {
                return Some(WindowMenuAction::MoveToWorkspace(ws as u8));
            }
        }
        None
    }
}

impl Desktop {
    /// Returns whether the titlebar right-click Window Context Menu is currently open.
    pub const fn window_menu_open(&self) -> bool {
        self.window_menu.is_some()
    }

    /// Returns the bounding rectangle of the currently open titlebar Window Context Menu, if any.
    pub const fn window_menu_rect(&self) -> Option<Rect> {
        match self.window_menu {
            Some(menu) => Some(menu.rect),
            None => None,
        }
    }

    /// Returns the target window ID associated with the currently open Window Context Menu, if any.
    pub const fn window_menu_target_window(&self) -> Option<WindowId> {
        match self.window_menu {
            Some(menu) => Some(menu.window_id),
            None => None,
        }
    }

    /// Returns the clickable rectangle of a named item inside the open Window Context Menu
    /// (`"minimize"`, `"maximize"`, `"snap_left"`, `"snap_right"`, `"always_on_top"`,
    /// `"ws_1"`..`"ws_4"`, `"close"`).
    pub fn window_menu_item_rect(&self, id: &str) -> Option<Rect> {
        let menu = self.window_menu?;
        let action = match id {
            "minimize" => WindowMenuAction::Minimize,
            "maximize" | "restore" => WindowMenuAction::MaximizeOrRestore,
            "snap_left" => WindowMenuAction::SnapLeft,
            "snap_right" => WindowMenuAction::SnapRight,
            "always_on_top" => WindowMenuAction::AlwaysOnTop,
            "ws_1" => WindowMenuAction::MoveToWorkspace(0),
            "ws_2" => WindowMenuAction::MoveToWorkspace(1),
            "ws_3" => WindowMenuAction::MoveToWorkspace(2),
            "ws_4" => WindowMenuAction::MoveToWorkspace(3),
            "close" => WindowMenuAction::Close,
            _ => return None,
        };
        Some(menu.action_rect(action))
    }

    pub(super) fn open_window_menu(&mut self, window_id: WindowId, px: i32, py: i32) {
        self.dismiss_window_menu();
        let menu = WindowContextMenu::at(
            window_id,
            px,
            py,
            self.work_area(),
            u32::from(self.scale_pct),
        );
        self.hovered_window_menu_item = menu.hit_action(px, py);
        self.window_menu = Some(menu);
        self.mark_shadowed_dirty(menu.rect, ShadowElevation::Floating);
    }

    pub(super) fn dismiss_window_menu(&mut self) -> bool {
        self.hovered_window_menu_item = None;
        if let Some(menu) = self.window_menu.take() {
            self.mark_shadowed_dirty(menu.rect, ShadowElevation::Floating);
            true
        } else {
            false
        }
    }

    pub(super) fn handle_window_menu_click(
        &mut self,
        px: i32,
        py: i32,
        outcomes: &mut Vec<DesktopOutcome>,
    ) -> bool {
        let Some(menu) = self.window_menu.take() else {
            return false;
        };
        self.hovered_window_menu_item = None;
        self.mark_shadowed_dirty(menu.rect, ShadowElevation::Floating);
        if !menu.rect.contains_point(px, py) {
            return false;
        }
        let Some(action) = menu.hit_action(px, py) else {
            return true;
        };
        let win_id = menu.window_id;
        match action {
            WindowMenuAction::Minimize => {
                let _ = self.minimize_window(win_id);
            }
            WindowMenuAction::MaximizeOrRestore => {
                if let Ok(bounds) = self.toggle_maximize_window(win_id) {
                    self.emit_window_resize_outcomes(win_id, bounds, outcomes);
                }
            }
            WindowMenuAction::SnapLeft => {
                if let Ok(bounds) = self.snap_window(win_id, WindowSnap::Left) {
                    self.emit_window_resize_outcomes(win_id, bounds, outcomes);
                }
            }
            WindowMenuAction::SnapRight => {
                if let Ok(bounds) = self.snap_window(win_id, WindowSnap::Right) {
                    self.emit_window_resize_outcomes(win_id, bounds, outcomes);
                }
            }
            WindowMenuAction::AlwaysOnTop => {
                let _ = self.toggle_always_on_top(win_id);
            }
            WindowMenuAction::MoveToWorkspace(ws) => {
                let _ = self.move_window_to_workspace(win_id, ws);
            }
            WindowMenuAction::Close => {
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
        }
        true
    }

    pub(super) fn render_window_menu(&mut self) {
        let clip = self.surface.bounds();
        self.render_window_menu_clipped(clip);
    }

    pub(super) fn render_window_menu_clipped(&mut self, clip: Rect) {
        let Some(menu) = self.window_menu else {
            return;
        };
        let Some(clip) = clip.intersect(self.surface.bounds()) else {
            return;
        };
        if ShadowElevation::Floating
            .expand_bounds(menu.rect)
            .intersect(clip)
            .is_none()
        {
            return;
        }
        let s = menu.scale_pct;
        let pal = self.shell_palette();
        let (is_max, is_aot, win_ws) = self
            .window(menu.window_id)
            .map(|w| {
                (
                    is_window_maximized(self, w),
                    (w.flags & WIN_FLAG_ALWAYS_ON_TOP) != 0,
                    w.workspace,
                )
            })
            .unwrap_or((false, false, self.active_workspace));

        draw_frosted_card_clipped(self, menu.rect, dp(12, s), ShadowElevation::Floating, clip);
        if menu.rect.intersect(clip).is_none() {
            return;
        }

        let hovered = self.hovered_window_menu_item;
        let font_px = dp(12, s);
        let row_r = dp(6, s);
        let max_label = if is_max { "Restore" } else { "Maximize" };
        let rows: [(usize, WindowMenuAction, &str, bool); 6] = [
            (0, WindowMenuAction::Minimize, "Minimize", false),
            (1, WindowMenuAction::MaximizeOrRestore, max_label, false),
            (2, WindowMenuAction::SnapLeft, "Snap Left", false),
            (3, WindowMenuAction::SnapRight, "Snap Right", false),
            (4, WindowMenuAction::AlwaysOnTop, "Always on Top", false),
            (6, WindowMenuAction::Close, "Close (Alt+F4)", true),
        ];

        for (slot, action, label, is_close) in rows {
            let ir = menu.row_rect(slot);
            if ir.intersect(clip).is_none() {
                continue;
            }
            let is_hov = hovered == Some(action);
            if is_hov {
                let fill = if is_close {
                    pal.capsule_close_hover
                } else {
                    pal.accent_subtle
                };
                fill_rounded_rect_clipped(&mut self.surface, ir, row_r, fill, clip);
            }
            let bar_c = if is_close {
                if is_hov { Color::WHITE } else { pal.danger }
            } else if is_hov {
                pal.accent
            } else {
                pal.text_muted
            };
            fill_rounded_rect_clipped(
                &mut self.surface,
                Rect::new(
                    ir.x + dp(5, s) as i32,
                    ir.y + dp(7, s) as i32,
                    dp(3, s),
                    ir.h.saturating_sub(dp(14, s)),
                ),
                1,
                bar_c,
                clip,
            );
            let text_c = if is_close && is_hov {
                Color::WHITE
            } else if is_close {
                pal.danger
            } else {
                pal.text_primary
            };
            let weight = if is_hov {
                FontWeight::Medium
            } else {
                FontWeight::Regular
            };
            draw_vcentered_clipped(
                self,
                ir,
                ir.x + dp(14, s) as i32,
                weight,
                font_px,
                text_c,
                label,
                clip,
            );
            if action == WindowMenuAction::AlwaysOnTop && is_aot {
                let r = dp(4, s).max(3);
                fill_circle(
                    &mut self.surface,
                    ir.right() - dp(12, s) as i32,
                    ir.y + (ir.h / 2) as i32,
                    r,
                    pal.accent,
                    clip,
                );
            }
        }

        // Subtle horizontal dividers separating Workspace row and Close row.
        for after_slot in [4usize, 5usize] {
            let sy = menu.sep_y(after_slot);
            let sep = Rect::new(
                menu.rect.x + dp(10, s) as i32,
                sy,
                menu.rect.w.saturating_sub(dp(20, s)),
                1,
            );
            if let Some(vis) = sep.intersect(clip) {
                self.surface.fill_rect(vis, pal.border_inactive);
            }
        }

        // Compact inline Move-to-Workspace [W1][W2][W3][W4] row.
        let ws_row = menu.row_rect(5);
        if ws_row.intersect(clip).is_some() {
            draw_vcentered_clipped(
                self,
                ws_row,
                ws_row.x + dp(8, s) as i32,
                FontWeight::Medium,
                dp(11, s),
                pal.text_secondary,
                "Move to",
                clip,
            );
            let pills = menu.workspace_pill_rects();
            let pill_r = dp(5, s);
            let pill_px = dp(10, s);
            for (ws, pr) in pills.into_iter().enumerate() {
                if pr.intersect(clip).is_none() {
                    continue;
                }
                let is_cur = ws as u8 == win_ws;
                let is_hov = hovered == Some(WindowMenuAction::MoveToWorkspace(ws as u8));
                let bg = if is_cur {
                    pal.accent
                } else if is_hov {
                    pal.accent_subtle
                } else {
                    pal.capsule_bg
                };
                fill_rounded_rect_clipped(&mut self.surface, pr, pill_r, bg, clip);
                let border = if is_cur || is_hov {
                    pal.accent
                } else {
                    pal.border_inactive
                };
                stroke_rounded_rect(&mut self.surface, pr, pill_r, 1, border, clip);
                let lbl = format!("W{}", ws + 1);
                let (lw, _) = self
                    .typography
                    .measure_text(FontFamily::Sans, pill_px, &lbl);
                let fg = if is_cur {
                    Color::WHITE
                } else {
                    pal.text_primary
                };
                draw_vcentered_clipped(
                    self,
                    pr,
                    pr.x + (pr.w.saturating_sub(lw) / 2) as i32,
                    FontWeight::Bold,
                    pill_px,
                    fg,
                    &lbl,
                    clip,
                );
            }
        }
    }

    /// Returns whether the Dock tile right-click context menu is currently open.
    pub const fn dock_menu_open(&self) -> bool {
        self.dock_menu.is_some()
    }

    /// Returns the bounding rectangle of the currently open Dock context menu, if any.
    pub fn dock_menu_rect(&self) -> Option<Rect> {
        self.dock_menu.as_ref().map(|m| m.rect)
    }

    /// Returns the clickable rectangle for `"focus"`, `"new_window"`, or `"close"` inside the open
    /// Dock context menu.
    pub fn dock_menu_item_rect(&self, id: &str) -> Option<Rect> {
        let menu = self.dock_menu.as_ref()?;
        let act = match id {
            "focus" => DockMenuAction::Focus,
            "new_window" => DockMenuAction::NewWindow,
            "close" => DockMenuAction::Close,
            _ => return None,
        };
        menu.action_rect(act)
    }

    pub(super) fn open_dock_menu(
        &mut self,
        tile: Rect,
        launch_id: String,
        target_win: Option<WindowId>,
        pinned_idx: Option<usize>,
    ) {
        self.dismiss_dock_menu();
        let menu = DockContextMenu::anchored(
            tile,
            launch_id,
            target_win,
            pinned_idx,
            self.width(),
            self.height(),
            self.chrome_scale_pct(),
        );
        if menu.actions.is_empty() {
            return;
        }
        self.hovered_dock_menu_item = menu.hit_action(self.pointer.x, self.pointer.y);
        let rect = menu.rect;
        self.dock_menu = Some(menu);
        self.mark_shadowed_dirty(rect, ShadowElevation::Floating);
    }

    pub(super) fn dismiss_dock_menu(&mut self) -> bool {
        self.hovered_dock_menu_item = None;
        if let Some(menu) = self.dock_menu.take() {
            self.mark_shadowed_dirty(menu.rect, ShadowElevation::Floating);
            true
        } else {
            false
        }
    }

    pub(super) fn handle_dock_menu_click(
        &mut self,
        px: i32,
        py: i32,
        outcomes: &mut Vec<DesktopOutcome>,
    ) -> bool {
        let Some(menu) = self.dock_menu.take() else {
            return false;
        };
        self.hovered_dock_menu_item = None;
        self.mark_shadowed_dirty(menu.rect, ShadowElevation::Floating);
        if !menu.rect.contains_point(px, py) {
            return false;
        }
        let Some(action) = menu.hit_action(px, py) else {
            return true;
        };
        match action {
            DockMenuAction::Focus => {
                if let Some(wid) = menu.target_win
                    && self.activate_window(wid).is_ok()
                {
                    outcomes.push(DesktopOutcome::WindowActivated(wid));
                } else if let Some(idx) = menu.pinned_idx {
                    self.trigger_pinned_app(idx, &menu.launch_id, false, outcomes);
                }
            }
            DockMenuAction::NewWindow => {
                if !menu.launch_id.is_empty() {
                    let cmd = if menu.launch_id == "terminal" && menu.target_win.is_some() {
                        String::from("new_terminal")
                    } else {
                        menu.launch_id
                    };
                    outcomes.push(DesktopOutcome::LaunchRequested(cmd));
                }
            }
            DockMenuAction::Close => {
                if let Some(wid) = menu.target_win
                    && self.close_window(wid).is_ok()
                {
                    outcomes.push(DesktopOutcome::Action(ActionEvent {
                        window_id: wid,
                        node_id: 0,
                        action: String::from("close"),
                        arg: String::new(),
                    }));
                    outcomes.push(DesktopOutcome::WindowClosed(wid));
                }
            }
        }
        true
    }

    pub(super) fn render_dock_menu(&mut self) {
        let clip = self.surface.bounds();
        self.render_dock_menu_clipped(clip);
    }

    pub(super) fn render_dock_menu_clipped(&mut self, clip: Rect) {
        let Some(menu) = self.dock_menu.clone() else {
            return;
        };
        let Some(clip) = clip.intersect(self.surface.bounds()) else {
            return;
        };
        if ShadowElevation::Floating
            .expand_bounds_scaled(menu.rect, self.display_scale)
            .intersect(clip)
            .is_none()
        {
            return;
        }
        let s = menu.scale_pct;
        let pal = self.shell_palette();
        draw_frosted_card_clipped(self, menu.rect, dp(12, s), ShadowElevation::Floating, clip);
        if menu.rect.intersect(clip).is_none() {
            return;
        }
        let hovered = self.hovered_dock_menu_item;
        let font_px = dp(12, s);
        let row_r = dp(6, s);
        for (idx, &action) in menu.actions.iter().enumerate() {
            let ir = menu.row_rect(idx);
            if ir.intersect(clip).is_none() {
                continue;
            }
            let is_close = action == DockMenuAction::Close;
            let is_hov = hovered == Some(action);
            if is_hov {
                let fill = if is_close {
                    pal.capsule_close_hover
                } else {
                    pal.accent_subtle
                };
                fill_rounded_rect_clipped(&mut self.surface, ir, row_r, fill, clip);
            }
            let label = match action {
                DockMenuAction::Focus => "Focus",
                DockMenuAction::NewWindow => "New Window",
                DockMenuAction::Close => "Close",
            };
            let text_c = if is_close && is_hov {
                Color::WHITE
            } else if is_close {
                pal.danger
            } else {
                pal.text_primary
            };
            let weight = if is_hov {
                FontWeight::Medium
            } else {
                FontWeight::Regular
            };
            draw_vcentered_clipped(
                self,
                ir,
                ir.x + dp(12, s) as i32,
                weight,
                font_px,
                text_c,
                label,
                clip,
            );
        }
    }
}
