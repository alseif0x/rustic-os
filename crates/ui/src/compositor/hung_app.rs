// SPDX-License-Identifier: Apache-2.0
//! Hung-App "Force Close" modal dialog and graceful-close grace timer (`4,000 ms`) for
//! [`Desktop`]. Uses calm frosted v6 surfaces, `Warning` SDF icon, Wait / crimson Force Close
//! actions, Escape/Enter accessibility, and strict dirty-rect invalidation (`mark_shadowed_dirty`).

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::color::Color;
use crate::draw::{fill_rounded_rect_clipped, stroke_rounded_rect};
use crate::glyph_atlas::{FontFamily, FontWeight};
use crate::icons::{CursorShape, IconId};
use crate::input::{
    ABS_MAX, InputEvent, KEY_ENTER, KEY_ESC, KEY_KPENTER, KEY_LEFT, KEY_LEFTALT, KEY_LEFTCTRL,
    KEY_LEFTMETA, KEY_LEFTSHIFT, KEY_RIGHT, KEY_RIGHTALT, KEY_RIGHTCTRL, KEY_RIGHTMETA,
    KEY_RIGHTSHIFT, KEY_TAB, MouseButton,
};
use crate::semantic::WindowId;
use crate::shadow::ShadowElevation;
use crate::surface::Rect;

use super::render::{draw_frosted_card_clipped, draw_text_w, draw_vcentered_clipped};
use super::shell_theme::dp;
use super::{Desktop, DesktopOutcome, UiError};

/// Default graceful-close grace timeout (`4,000 ms`) before presenting the hung-app prompt.
pub const HUNG_APP_TIMEOUT_MS: u64 = 4_000;

/// Maximum concurrent pending graceful-close timers tracked by the compositor.
pub const MAX_PENDING_CLOSE: usize = 16;

/// Interactive button inside the Hung-App "Force Close" modal dialog.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HungAppButton {
    Wait,
    ForceClose,
}

/// Active hung-app prompt metadata displayed centered over the desktop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HungAppPrompt {
    pub window_id: WindowId,
    pub owner_pid: u64,
    pub title: String,
}

/// Compositor-owned state for pending graceful-close timers and the active hung-app dialog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HungAppState {
    /// Bounded pending graceful close entries: `(win_id, owner_pid, title, deadline_ms)`.
    pub(super) pending_close: Vec<(WindowId, u64, String, u64)>,
    active_prompt: Option<HungAppPrompt>,
    hovered_button: Option<HungAppButton>,
    focused_button: HungAppButton,
    virtual_clock_ms: u64,
    graceful_close_enabled: bool,
}

impl Default for HungAppState {
    fn default() -> Self {
        Self::new()
    }
}

impl HungAppState {
    /// Creates an empty idle hung-app tracker with safe `Wait` default focus.
    pub const fn new() -> Self {
        Self {
            pending_close: Vec::new(),
            active_prompt: None,
            hovered_button: None,
            focused_button: HungAppButton::Wait,
            virtual_clock_ms: 0,
            graceful_close_enabled: false,
        }
    }

    /// Returns `true` while the centered "App Not Responding" dialog is visible.
    pub const fn is_active(&self) -> bool {
        self.active_prompt.is_some()
    }

    /// Returns the currently displayed hung-app prompt metadata, if any.
    pub fn active(&self) -> Option<&HungAppPrompt> {
        self.active_prompt.as_ref()
    }

    /// Returns the currently hovered button inside the hung-app dialog, if any.
    pub const fn hovered_button(&self) -> Option<HungAppButton> {
        self.hovered_button
    }

    /// Returns the currently keyboard-focused button inside the hung-app dialog (safe default: `Wait`).
    pub const fn focused_button(&self) -> HungAppButton {
        self.focused_button
    }
}

struct HungAppLayout {
    card: Rect,
    icon_box: Rect,
    title_rect: Rect,
    sub_rect: Rect,
    wait_btn: Rect,
    force_close_btn: Rect,
}

impl HungAppLayout {
    fn compute(desktop: &Desktop) -> Self {
        let s = desktop.chrome_scale_pct();
        let dw = desktop.width();
        let dh = desktop.height();
        let pad = dp(20, s);
        let gap = dp(12, s);
        let card_w = dp(436, s).min(dw.saturating_sub(dp(24, s)).max(260));
        let card_h = dp(184, s).min(dh.saturating_sub(dp(24, s)).max(140));
        let card_x = (dw.saturating_sub(card_w) / 2) as i32;
        let card_y = (dh.saturating_sub(card_h) / 2) as i32;
        let card = Rect::new(card_x, card_y, card_w, card_h);

        let ix = card.x + pad as i32;
        let iy = card.y + pad as i32;
        let iw = card.w.saturating_sub(pad * 2);

        let icon_sz = dp(40, s);
        let icon_box = Rect::new(ix, iy, icon_sz, icon_sz);

        let tx = ix + (icon_sz + dp(14, s)) as i32;
        let tw = iw.saturating_sub(icon_sz + dp(14, s));
        let title_rect = Rect::new(tx, iy, tw, dp(24, s));
        let sub_rect = Rect::new(tx, title_rect.bottom() + dp(4, s) as i32, tw, dp(42, s));

        let btn_h = dp(36, s);
        let btn_y = card.bottom() - (pad + btn_h) as i32;
        let force_w = dp(126, s).min(iw / 2);
        let wait_w = dp(92, s).min(iw.saturating_sub(force_w + gap));
        let force_x = card.right() - (pad + force_w) as i32;
        let wait_x = force_x - (wait_w + gap) as i32;

        Self {
            card,
            icon_box,
            title_rect,
            sub_rect,
            wait_btn: Rect::new(wait_x, btn_y, wait_w, btn_h),
            force_close_btn: Rect::new(force_x, btn_y, force_w, btn_h),
        }
    }
}

fn format_hung_title(raw: &str) -> String {
    let trimmed = raw.trim();
    let label = if trimmed.is_empty() {
        "Application"
    } else {
        trimmed
    };
    let mut short = String::new();
    for (idx, ch) in label.chars().enumerate() {
        if idx >= 26 {
            short.push_str("...");
            break;
        }
        short.push(ch);
    }
    format!("{short} is not responding")
}

impl Desktop {
    fn hung_app_now_ms(&self) -> u64 {
        self.clock_ms.max(self.hung_app.virtual_clock_ms)
    }

    /// Returns `true` when the centered "App Not Responding" modal dialog is visible.
    pub const fn has_hung_app_prompt(&self) -> bool {
        self.hung_app.is_active()
    }

    /// Returns metadata for the active hung-app modal dialog, if open.
    pub fn hung_app_prompt(&self) -> Option<&HungAppPrompt> {
        self.hung_app.active()
    }

    /// Returns the number of windows currently awaiting graceful close before the hung-app prompt.
    pub fn pending_close_count(&self) -> usize {
        self.hung_app.pending_close.len()
    }

    /// Returns the centered bounding rectangle of the active hung-app dialog card, if open.
    pub fn hung_app_dialog_rect(&self) -> Option<Rect> {
        self.hung_app
            .is_active()
            .then(|| HungAppLayout::compute(self).card)
    }

    /// Returns the interactive button rectangle (`Wait` or `ForceClose`) when the dialog is open.
    pub fn hung_app_button_rect(&self, button: HungAppButton) -> Option<Rect> {
        if !self.hung_app.is_active() {
            return None;
        }
        let layout = HungAppLayout::compute(self);
        Some(match button {
            HungAppButton::Wait => layout.wait_btn,
            HungAppButton::ForceClose => layout.force_close_btn,
        })
    }

    /// Returns the currently keyboard-focused button inside the active hung-app dialog, if open.
    pub const fn hung_app_focused_button(&self) -> Option<HungAppButton> {
        if self.hung_app.is_active() {
            Some(self.hung_app.focused_button)
        } else {
            None
        }
    }

    /// Enables or disables graceful-close routing (`request_graceful_close` + `Action("close")`)
    /// for live non-overlay client windows (`owner_pid > 0`).
    pub fn set_graceful_close_enabled(&mut self, enabled: bool) {
        self.hung_app.graceful_close_enabled = enabled;
    }

    /// Returns whether live user-initiated close actions route through graceful-close grace timers.
    pub const fn graceful_close_enabled(&self) -> bool {
        self.hung_app.graceful_close_enabled
    }

    /// Unified user-initiated close path shared across Close capsule, `Alt+F4`, titlebar menu,
    /// dock menu, and Mission Control Overview.
    pub(super) fn request_user_close(
        &mut self,
        win_id: WindowId,
        outcomes: &mut Vec<DesktopOutcome>,
    ) {
        let use_graceful = self.hung_app.graceful_close_enabled
            && self.window(win_id).is_some_and(|w| {
                w.owner_pid > 0
                    && (w.flags & super::WIN_FLAG_OVERLAY) == 0
                    && (w.client_surface.is_some() || w.tree.nodes.len() > 1)
            });
        if use_graceful {
            if self.request_graceful_close(win_id).is_ok() {
                outcomes.push(DesktopOutcome::Action(super::ActionEvent {
                    window_id: win_id,
                    node_id: 0,
                    action: String::from("close"),
                    arg: String::new(),
                }));
            }
            return;
        }
        if self.close_window(win_id).is_ok() {
            outcomes.push(DesktopOutcome::Action(super::ActionEvent {
                window_id: win_id,
                node_id: 0,
                action: String::from("close"),
                arg: String::new(),
            }));
            outcomes.push(DesktopOutcome::WindowClosed(win_id));
        }
    }

    /// Marks window `win_id` as awaiting graceful close with the default [`HUNG_APP_TIMEOUT_MS`]
    /// (`4,000 ms`) grace period before showing the "App Not Responding" Force Close dialog.
    pub fn request_graceful_close(&mut self, win_id: WindowId) -> Result<(), UiError> {
        self.mark_close_pending(win_id, HUNG_APP_TIMEOUT_MS)
    }

    /// Marks window `win_id` as pending graceful close; if it still exists after `timeout_ms`
    /// milliseconds, the centered hung-app Force Close dialog automatically appears.
    pub fn mark_close_pending(&mut self, win_id: WindowId, timeout_ms: u64) -> Result<(), UiError> {
        let (owner_pid, title) = self
            .window(win_id)
            .map(|w| (w.owner_pid, w.title.clone()))
            .ok_or(UiError::WindowNotFound)?;
        let now = self.hung_app_now_ms();
        self.hung_app.virtual_clock_ms = now;
        if timeout_ms == 0 {
            return self.show_hung_app_prompt(win_id);
        }
        let deadline = now.saturating_add(timeout_ms);
        self.hung_app
            .pending_close
            .retain(|&(wid, _, _, _)| wid != win_id);
        if self.hung_app.pending_close.len() >= MAX_PENDING_CLOSE {
            self.hung_app.pending_close.remove(0);
        }
        self.hung_app
            .pending_close
            .push((win_id, owner_pid, title, deadline));
        Ok(())
    }

    /// Immediately displays the centered "App Not Responding" Force Close dialog for `win_id`.
    pub fn show_hung_app_prompt(&mut self, win_id: WindowId) -> Result<(), UiError> {
        let (owner_pid, title) = self
            .window(win_id)
            .map(|w| (w.owner_pid, w.title.clone()))
            .ok_or(UiError::WindowNotFound)?;
        self.hung_app
            .pending_close
            .retain(|&(wid, _, _, _)| wid != win_id);

        // Clear transient menus/drags cleanly without forcing a full-screen repaint.
        self.drag = None;
        self.snap_preview = None;
        if let Some(menu) = self.context_menu.take() {
            self.hovered_context_item = None;
            self.mark_shadowed_dirty(menu.rect, ShadowElevation::Floating);
        }
        let _ = self.dismiss_window_menu();
        let _ = self.dismiss_dock_menu();
        let _ = self.dismiss_tray_popup();
        self.super_tap_clean = false;

        self.hung_app.active_prompt = Some(HungAppPrompt {
            window_id: win_id,
            owner_pid,
            title,
        });
        self.hung_app.hovered_button = None;
        self.hung_app.focused_button = HungAppButton::Wait;
        self.set_cursor_shape(CursorShape::Arrow);
        let card = HungAppLayout::compute(self).card;
        self.mark_shadowed_dirty(card, ShadowElevation::Floating);
        Ok(())
    }

    /// Alias for [`Self::show_hung_app_prompt`] displaying the centered hung-app modal dialog.
    pub fn show_hung_app_dialog(&mut self, win_id: WindowId) -> Result<(), UiError> {
        self.show_hung_app_prompt(win_id)
    }

    /// Dismisses the active hung-app dialog (`Wait` action) and extends that window's grace timer
    /// by another [`HUNG_APP_TIMEOUT_MS`] (`4,000 ms`) if the window is still open.
    pub fn dismiss_hung_app_prompt(&mut self) -> bool {
        let Some(prompt) = self.hung_app.active_prompt.take() else {
            return false;
        };
        self.hung_app.hovered_button = None;
        self.set_cursor_shape(CursorShape::Arrow);
        let card = HungAppLayout::compute(self).card;
        self.mark_shadowed_dirty(card, ShadowElevation::Floating);
        if self.window(prompt.window_id).is_some() {
            let _ = self.mark_close_pending(prompt.window_id, HUNG_APP_TIMEOUT_MS);
        }
        true
    }

    pub(super) fn clear_hung_app_for_window(&mut self, win_id: WindowId) {
        self.hung_app
            .pending_close
            .retain(|&(wid, _, _, _)| wid != win_id);
        if self
            .hung_app
            .active_prompt
            .as_ref()
            .is_some_and(|p| p.window_id == win_id)
        {
            self.hung_app.active_prompt = None;
            self.hung_app.hovered_button = None;
            self.set_cursor_shape(CursorShape::Arrow);
            let card = HungAppLayout::compute(self).card;
            self.mark_shadowed_dirty(card, ShadowElevation::Floating);
        }
    }

    pub(super) fn sync_hung_app_clock_ms(&mut self, now_ms: u64) -> bool {
        if now_ms > self.hung_app.virtual_clock_ms {
            self.hung_app.virtual_clock_ms = now_ms;
        }
        self.check_hung_app_timeouts(self.hung_app.virtual_clock_ms)
    }

    pub(super) fn tick_hung_app_dt(&mut self, dt_ms: u32) -> bool {
        if self.hung_app.pending_close.is_empty() && !self.hung_app.is_active() {
            return false;
        }
        // Only advance the virtual clock from dt_ms when wall-clock `sync_clock_ms` is not active
        // (avoids double-counting in `guest.rs` which drives both `sync_clock_ms` and `tick`).
        if self.clock_ms == 0 {
            self.hung_app.virtual_clock_ms = self
                .hung_app
                .virtual_clock_ms
                .saturating_add(u64::from(dt_ms.max(1)));
        }
        let now = self.hung_app_now_ms();
        self.check_hung_app_timeouts(now)
    }

    fn check_hung_app_timeouts(&mut self, now_ms: u64) -> bool {
        let mut changed = false;

        // If the window behind an open prompt exited gracefully, auto-dismiss cleanly.
        if let Some(wid) = self.hung_app.active_prompt.as_ref().map(|p| p.window_id)
            && self.window(wid).is_none()
        {
            self.hung_app.active_prompt = None;
            self.hung_app.hovered_button = None;
            self.set_cursor_shape(CursorShape::Arrow);
            let card = HungAppLayout::compute(self).card;
            self.mark_shadowed_dirty(card, ShadowElevation::Floating);
            changed = true;
        }

        // Prune pending entries whose windows closed gracefully before the timeout.
        self.hung_app
            .pending_close
            .retain(|&(wid, _, _, _)| self.windows.iter().any(|w| w.id == wid));

        if self.hung_app.is_active() {
            return changed;
        }

        if let Some(idx) = self
            .hung_app
            .pending_close
            .iter()
            .position(|&(_, _, _, deadline)| now_ms >= deadline)
        {
            let (wid, _, _, _) = self.hung_app.pending_close.remove(idx);
            if self.show_hung_app_prompt(wid).is_ok() {
                changed = true;
            }
        }
        changed
    }

    pub(super) fn hung_app_shadow_bounds(&self) -> Option<Rect> {
        if !self.hung_app.is_active() {
            return None;
        }
        let card = HungAppLayout::compute(self).card;
        ShadowElevation::Floating
            .expand_bounds_scaled(card, self.display_scale)
            .intersect(self.surface.bounds())
    }

    fn force_close_active_hung_app(&mut self, outcomes: &mut Vec<DesktopOutcome>) {
        let Some(prompt) = self.hung_app.active_prompt.take() else {
            return;
        };
        self.hung_app.hovered_button = None;
        self.hung_app
            .pending_close
            .retain(|&(wid, _, _, _)| wid != prompt.window_id);
        self.set_cursor_shape(CursorShape::Arrow);
        let card = HungAppLayout::compute(self).card;
        self.mark_shadowed_dirty(card, ShadowElevation::Floating);

        if self.close_window(prompt.window_id).is_ok() {
            outcomes.push(DesktopOutcome::WindowClosed(prompt.window_id));
        }
        outcomes.push(DesktopOutcome::LaunchRequested(format!(
            "force_kill:{}",
            prompt.owner_pid
        )));
    }

    pub(super) fn handle_hung_app_input(
        &mut self,
        event: InputEvent,
        outcomes: &mut Vec<DesktopOutcome>,
    ) {
        if !self.hung_app.is_active() {
            return;
        }
        let layout = HungAppLayout::compute(self);
        match event {
            InputEvent::PointerMoveAbs { x_norm, y_norm } => {
                let max_x = self.surface.width().saturating_sub(1);
                let max_y = self.surface.height().saturating_sub(1);
                let px = ((u64::from(x_norm.min(ABS_MAX)) * u64::from(max_x)) / u64::from(ABS_MAX))
                    as i32;
                let py = ((u64::from(y_norm.min(ABS_MAX)) * u64::from(max_y)) / u64::from(ABS_MAX))
                    as i32;
                self.update_hung_app_pointer(px, py, &layout);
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
                self.update_hung_app_pointer(px, py, &layout);
            }
            InputEvent::PointerButton {
                button: MouseButton::Left,
                pressed: true,
            } => {
                self.pointer.left_down = true;
                self.pointer.visible = true;
                self.super_tap_clean = false;
                self.cursor_only_dirty = true;
                let (px, py) = (self.pointer.x, self.pointer.y);
                if layout.wait_btn.contains_point(px, py) {
                    let _ = self.dismiss_hung_app_prompt();
                } else if layout.force_close_btn.contains_point(px, py) {
                    self.force_close_active_hung_app(outcomes);
                }
            }
            InputEvent::PointerButton {
                button: MouseButton::Left,
                pressed: false,
            } => {
                self.pointer.left_down = false;
            }
            InputEvent::PointerButton { pressed: true, .. } => {
                self.pointer.visible = true;
                self.super_tap_clean = false;
                self.cursor_only_dirty = true;
            }
            InputEvent::PointerButton { pressed: false, .. }
            | InputEvent::PointerScroll { .. }
            | InputEvent::PointerScrollH { .. } => {}
            InputEvent::Key { code, pressed } => {
                self.super_tap_clean = false;
                match code {
                    KEY_LEFTSHIFT | KEY_RIGHTSHIFT => self.modifiers.shift = pressed,
                    KEY_LEFTCTRL | KEY_RIGHTCTRL => self.modifiers.ctrl = pressed,
                    KEY_LEFTALT => self.modifiers.alt = pressed,
                    KEY_RIGHTALT => self.modifiers.altgr = pressed,
                    KEY_LEFTMETA | KEY_RIGHTMETA => self.modifiers.meta = pressed,
                    KEY_ESC if pressed => {
                        let _ = self.dismiss_hung_app_prompt();
                    }
                    KEY_TAB if pressed => {
                        self.hung_app.focused_button = match self.hung_app.focused_button {
                            HungAppButton::Wait => HungAppButton::ForceClose,
                            HungAppButton::ForceClose => HungAppButton::Wait,
                        };
                        self.mark_shadowed_dirty(layout.card, ShadowElevation::Floating);
                    }
                    KEY_LEFT if pressed => {
                        if self.hung_app.focused_button != HungAppButton::Wait {
                            self.hung_app.focused_button = HungAppButton::Wait;
                            self.mark_shadowed_dirty(layout.card, ShadowElevation::Floating);
                        }
                    }
                    KEY_RIGHT if pressed => {
                        if self.hung_app.focused_button != HungAppButton::ForceClose {
                            self.hung_app.focused_button = HungAppButton::ForceClose;
                            self.mark_shadowed_dirty(layout.card, ShadowElevation::Floating);
                        }
                    }
                    KEY_ENTER | KEY_KPENTER if pressed => match self.hung_app.focused_button {
                        HungAppButton::Wait => {
                            let _ = self.dismiss_hung_app_prompt();
                        }
                        HungAppButton::ForceClose => {
                            self.force_close_active_hung_app(outcomes);
                        }
                    },
                    _ => {}
                }
            }
        }
    }

    fn update_hung_app_pointer(&mut self, px: i32, py: i32, layout: &HungAppLayout) {
        let moved = !self.pointer.visible || self.pointer.x != px || self.pointer.y != py;
        self.pointer.x = px;
        self.pointer.y = py;
        self.pointer.visible = true;
        if moved {
            self.cursor_only_dirty = true;
        }
        let next_hover = if layout.wait_btn.contains_point(px, py) {
            Some(HungAppButton::Wait)
        } else if layout.force_close_btn.contains_point(px, py) {
            Some(HungAppButton::ForceClose)
        } else {
            None
        };
        let next_cursor = if next_hover.is_some() {
            CursorShape::Hand
        } else {
            CursorShape::Arrow
        };
        self.set_cursor_shape(next_cursor);
        if next_hover != self.hung_app.hovered_button {
            self.hung_app.hovered_button = next_hover;
            self.mark_shadowed_dirty(layout.card, ShadowElevation::Floating);
        }
    }

    pub(super) fn render_hung_app_dialog(&mut self) {
        let clip = self.surface.bounds();
        self.render_hung_app_dialog_clipped(clip);
    }

    pub(super) fn render_hung_app_dialog_clipped(&mut self, clip: Rect) {
        let Some(prompt) = self.hung_app.active_prompt.clone() else {
            return;
        };
        let Some(clip) = clip.intersect(self.surface.bounds()) else {
            return;
        };
        let layout = HungAppLayout::compute(self);
        if ShadowElevation::Floating
            .expand_bounds_scaled(layout.card, self.display_scale)
            .intersect(clip)
            .is_none()
        {
            return;
        }

        let s = self.chrome_scale_pct();
        let pal = self.shell_palette();
        let radius = dp(16, s);
        draw_frosted_card_clipped(self, layout.card, radius, ShadowElevation::Floating, clip);

        let Some(vis_card) = layout.card.intersect(clip) else {
            return;
        };

        // 1. Calm amber Warning SDF emblem badge.
        let icon_r = dp(10, s);
        let icon_bg = pal.warn.with_alpha(if pal.is_light() { 34 } else { 42 });
        fill_rounded_rect_clipped(
            &mut self.surface,
            layout.icon_box,
            icon_r,
            icon_bg,
            vis_card,
        );
        stroke_rounded_rect(
            &mut self.surface,
            layout.icon_box,
            icon_r,
            dp(1, s),
            pal.warn.with_alpha(120),
            vis_card,
        );
        let glyph_sz = dp(22, s);
        let gx = layout.icon_box.x + (layout.icon_box.w.saturating_sub(glyph_sz) / 2) as i32;
        let gy = layout.icon_box.y + (layout.icon_box.h.saturating_sub(glyph_sz) / 2) as i32;
        if let Some(ic) = layout.icon_box.intersect(vis_card) {
            self.icon_atlas.draw_icon(
                &mut self.surface,
                IconId::Warning,
                gx,
                gy,
                glyph_sz,
                pal.warn,
                ic,
            );
        }

        // 2. Title + calm 2-line subtitle.
        let title_str = format_hung_title(&prompt.title);
        draw_vcentered_clipped(
            self,
            layout.title_rect,
            layout.title_rect.x,
            FontWeight::Bold,
            dp(15, s),
            pal.text_primary,
            &title_str,
            vis_card,
        );

        let sub_px = dp(12, s);
        let sub_line_1 = "You can wait a moment or force close";
        let sub_line_2 = "this application.";
        if let Some(sc) = layout.sub_rect.intersect(vis_card) {
            draw_text_w(
                &mut self.surface,
                &mut self.typography,
                FontWeight::Regular,
                sub_px,
                layout.sub_rect.x,
                layout.sub_rect.y,
                pal.text_secondary,
                sub_line_1,
                Some(sc),
            );
            draw_text_w(
                &mut self.surface,
                &mut self.typography,
                FontWeight::Regular,
                sub_px,
                layout.sub_rect.x,
                layout.sub_rect.y + dp(18, s) as i32,
                pal.text_secondary,
                sub_line_2,
                Some(sc),
            );
        }

        // 3. Two clean v6 action buttons: tonal "Wait" + crimson "Force Close".
        let hovered = self.hung_app.hovered_button;
        let focused = self.hung_app.focused_button;
        let btn_r = dp(10, s);
        let btn_px = dp(13, s);
        let bw = dp(1, s);

        let wait_bg = if hovered == Some(HungAppButton::Wait) {
            pal.capsule_hover
        } else {
            pal.capsule_bg
        };
        fill_rounded_rect_clipped(&mut self.surface, layout.wait_btn, btn_r, wait_bg, vis_card);
        stroke_rounded_rect(
            &mut self.surface,
            layout.wait_btn,
            btn_r,
            bw,
            if focused == HungAppButton::Wait {
                pal.accent
            } else {
                pal.glass_border
            },
            vis_card,
        );
        let (ww, _) = self.typography.measure_text_weighted(
            FontFamily::Sans,
            FontWeight::Medium,
            btn_px,
            "Wait",
        );
        draw_vcentered_clipped(
            self,
            layout.wait_btn,
            layout.wait_btn.x + (layout.wait_btn.w.saturating_sub(ww) / 2) as i32,
            FontWeight::Medium,
            btn_px,
            pal.text_primary,
            "Wait",
            vis_card,
        );

        let crimson_base = pal.danger;
        let force_bg = if hovered == Some(HungAppButton::ForceClose) {
            crimson_base.lighten(14)
        } else {
            crimson_base
        };
        fill_rounded_rect_clipped(
            &mut self.surface,
            layout.force_close_btn,
            btn_r,
            force_bg,
            vis_card,
        );
        let force_lbl = "Force Close";
        let (fw, _) = self.typography.measure_text_weighted(
            FontFamily::Sans,
            FontWeight::Bold,
            btn_px,
            force_lbl,
        );
        draw_vcentered_clipped(
            self,
            layout.force_close_btn,
            layout.force_close_btn.x + (layout.force_close_btn.w.saturating_sub(fw) / 2) as i32,
            FontWeight::Bold,
            btn_px,
            Color::WHITE,
            force_lbl,
            vis_card,
        );

        // Clear accessible focus ring on the currently focused button (safe default: Wait).
        let focus_rect = match focused {
            HungAppButton::Wait => layout.wait_btn,
            HungAppButton::ForceClose => layout.force_close_btn,
        };
        let ring_color = match focused {
            HungAppButton::Wait => pal.accent,
            HungAppButton::ForceClose => pal.danger.lighten(28),
        };
        let ring_scale = s.min(u32::from(u16::MAX)) as u16;
        super::a11y::draw_focus_ring(
            &mut self.surface,
            focus_rect,
            vis_card,
            ring_color,
            self.a11y,
            ring_scale,
        );
    }
}
