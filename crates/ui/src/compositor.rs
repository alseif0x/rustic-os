// SPDX-License-Identifier: Apache-2.0
//! Multi-window semantic-first compositor, window chrome rendering, action dispatch,
//! and strictly bounded authorized visual capture (`ADR-0006`, `R09`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::color::Color;
use crate::font::{GLYPH_HEIGHT, draw_text};
use crate::semantic::{NodeId, Role, SemanticNode, SemanticTree, WindowId};
use crate::surface::{CaptureResult, DamageTracker, Rect, Surface};

/// Maximum simultaneous windows managed by a [`Desktop`].
pub const MAX_WINDOWS: usize = 16;

/// Errors returned by [`Desktop`] compositor and semantic action operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UiError {
    WindowNotFound,
    NodeNotFound,
    UnsupportedAction,
    OutOfBounds,
    Unauthorized,
    TooManyWindows,
    InvalidGeometry,
}

impl fmt::Display for UiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::WindowNotFound => "window not found or hidden",
            Self::NodeNotFound => "semantic node not found",
            Self::UnsupportedAction => "action not supported by semantic node",
            Self::OutOfBounds => "region is empty or outside desktop bounds",
            Self::Unauthorized => "requested capture region exceeds authorized window bounds",
            Self::TooManyWindows => "maximum window capacity reached",
            Self::InvalidGeometry => "window geometry is invalid or too small for chrome",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for UiError {}

/// Fixed pixel metrics for window chrome and the desktop status bar.
pub struct WindowChrome;

impl WindowChrome {
    /// Height in pixels of each window's title bar.
    pub const TITLE_BAR_HEIGHT: u32 = 24;
    /// Height in pixels of the bottom desktop status bar.
    pub const STATUS_BAR_HEIGHT: u32 = 24;
    /// Width in pixels of each window's outer border.
    pub const BORDER_WIDTH: u32 = 2;

    /// Computes the title bar rectangle inside `window_bounds`.
    pub const fn title_bar_rect(window_bounds: Rect) -> Rect {
        let bw = Self::BORDER_WIDTH;
        let inner_w = window_bounds.w.saturating_sub(bw * 2);
        let avail_h = window_bounds.h.saturating_sub(bw * 2);
        let bar_h = if avail_h < Self::TITLE_BAR_HEIGHT {
            avail_h
        } else {
            Self::TITLE_BAR_HEIGHT
        };
        Rect::new(
            window_bounds.x.saturating_add_unsigned(bw),
            window_bounds.y.saturating_add_unsigned(bw),
            inner_w,
            bar_h,
        )
    }

    /// Computes the client content rectangle below the title bar and inside the border.
    pub const fn client_rect(window_bounds: Rect) -> Rect {
        let bw = Self::BORDER_WIDTH;
        let top_inset = bw + Self::TITLE_BAR_HEIGHT;
        let inner_w = window_bounds.w.saturating_sub(bw * 2);
        let inner_h = window_bounds.h.saturating_sub(top_inset + bw);
        Rect::new(
            window_bounds.x.saturating_add_unsigned(bw),
            window_bounds.y.saturating_add_unsigned(top_inset),
            inner_w,
            inner_h,
        )
    }
}

/// Recorded result of dispatching a semantic action to a window node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionEvent {
    pub window_id: WindowId,
    pub node_id: NodeId,
    pub action: String,
    pub arg: String,
}

/// Lightweight metadata snapshot returned by [`Desktop::list_windows`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowSummary {
    pub id: WindowId,
    pub owner_pid: u64,
    pub title: String,
    pub bounds: Rect,
    pub visible: bool,
    pub active: bool,
    pub z_order: usize,
}

/// Compositor-managed window owning its semantic tree and optional client pixel surface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Window {
    pub id: WindowId,
    pub owner_pid: u64,
    pub title: String,
    pub bounds: Rect,
    pub visible: bool,
    pub active: bool,
    pub tree: SemanticTree,
    pub client_surface: Option<Surface>,
}

impl Window {
    /// Returns this window's client content rectangle in desktop coordinates.
    pub const fn client_rect(&self) -> Rect {
        WindowChrome::client_rect(self.bounds)
    }
}

/// Software multi-window desktop compositor with semantic-first rendering and bounded capture.
#[derive(Clone, Debug)]
pub struct Desktop {
    surface: Surface,
    windows: Vec<Window>,
    next_window_id: WindowId,
    damage: DamageTracker,
    last_damage: Vec<Rect>,
}

impl Desktop {
    /// Creates a new `width x height` desktop surface and marks the initial frame dirty.
    pub fn new(width: u32, height: u32) -> Self {
        let surface = Surface::new(width, height, Color::DESKTOP_BG);
        let mut damage = DamageTracker::new();
        damage.mark_dirty(surface.bounds());
        Self {
            surface,
            windows: Vec::new(),
            next_window_id: 1,
            damage,
            last_damage: Vec::new(),
        }
    }

    /// Returns desktop width in pixels.
    pub const fn width(&self) -> u32 {
        self.surface.width()
    }

    /// Returns desktop height in pixels.
    pub const fn height(&self) -> u32 {
        self.surface.height()
    }

    /// Returns the most recently composited desktop surface.
    pub fn surface(&self) -> &Surface {
        &self.surface
    }

    /// Returns the pending damage tracker.
    pub fn damage(&self) -> &DamageTracker {
        &self.damage
    }

    /// Returns the bottom desktop status bar rectangle.
    pub const fn status_bar_rect(&self) -> Rect {
        let bar_h = if self.surface.height() < WindowChrome::STATUS_BAR_HEIGHT {
            self.surface.height()
        } else {
            WindowChrome::STATUS_BAR_HEIGHT
        };
        Rect::new(
            0,
            (self.surface.height() - bar_h) as i32,
            self.surface.width(),
            bar_h,
        )
    }

    /// Returns the currently active visible window ID, if any.
    pub fn active_window_id(&self) -> Option<WindowId> {
        self.windows
            .iter()
            .rev()
            .find(|w| w.visible && w.active)
            .map(|w| w.id)
    }

    /// Opens a new top-most active window owned by `owner_pid`.
    pub fn open_window(
        &mut self,
        owner_pid: u64,
        title: String,
        bounds: Rect,
    ) -> Result<WindowId, UiError> {
        if self.windows.len() >= MAX_WINDOWS {
            return Err(UiError::TooManyWindows);
        }
        validate_window_bounds(bounds)?;

        let id = self.next_window_id;
        self.next_window_id = self
            .next_window_id
            .checked_add(1)
            .ok_or(UiError::TooManyWindows)?;

        let desktop_bounds = self.surface.bounds();
        for existing in &mut self.windows {
            if existing.active {
                existing.active = false;
                if let Some(clamped) = existing.bounds.intersect(desktop_bounds) {
                    self.damage.mark_dirty(clamped);
                }
            }
        }

        let tree = SemanticTree::for_window(title.clone(), WindowChrome::client_rect(bounds));
        self.windows.push(Window {
            id,
            owner_pid,
            title,
            bounds,
            visible: true,
            active: true,
            tree,
            client_surface: None,
        });

        self.mark_clamped_dirty(bounds);
        self.mark_clamped_dirty(self.status_bar_rect());
        Ok(id)
    }

    /// Promotes window `id` to the top of the z-order and marks it active.
    pub fn activate_window(&mut self, id: WindowId) -> Result<(), UiError> {
        let pos = self
            .windows
            .iter()
            .position(|w| w.id == id)
            .ok_or(UiError::WindowNotFound)?;

        let desktop_bounds = self.surface.bounds();
        for existing in &mut self.windows {
            if existing.active {
                existing.active = false;
                if let Some(clamped) = existing.bounds.intersect(desktop_bounds) {
                    self.damage.mark_dirty(clamped);
                }
            }
        }

        let mut win = self.windows.remove(pos);
        win.visible = true;
        win.active = true;
        let bounds = win.bounds;
        self.windows.push(win);

        self.mark_clamped_dirty(bounds);
        self.mark_clamped_dirty(self.status_bar_rect());
        Ok(())
    }

    /// Closes window `id` and promotes the top-most remaining visible window to active.
    pub fn close_window(&mut self, id: WindowId) -> Result<(), UiError> {
        let pos = self
            .windows
            .iter()
            .position(|w| w.id == id)
            .ok_or(UiError::WindowNotFound)?;
        let removed = self.windows.remove(pos);
        self.mark_clamped_dirty(removed.bounds);

        let next_bounds = if removed.active {
            self.windows
                .iter_mut()
                .rev()
                .find(|w| w.visible)
                .map(|next_active| {
                    next_active.active = true;
                    next_active.bounds
                })
        } else {
            None
        };
        if let Some(bounds) = next_bounds {
            self.mark_clamped_dirty(bounds);
        }

        self.mark_clamped_dirty(self.status_bar_rect());
        Ok(())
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
        self.windows[pos].visible = visible;
        if !visible {
            self.windows[pos].active = false;
            let next_bounds = if was_active {
                self.windows
                    .iter_mut()
                    .rev()
                    .find(|w| w.visible)
                    .map(|next_active| {
                        next_active.active = true;
                        next_active.bounds
                    })
            } else {
                None
            };
            if let Some(next_bounds) = next_bounds {
                self.mark_clamped_dirty(next_bounds);
            }
        } else if self.active_window_id().is_none() {
            self.windows[pos].active = true;
        }
        self.mark_clamped_dirty(bounds);
        self.mark_clamped_dirty(self.status_bar_rect());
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
                visible: w.visible,
                active: w.active,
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
        let win = self
            .windows
            .iter_mut()
            .find(|w| w.id == id)
            .ok_or(UiError::WindowNotFound)?;
        win.tree = tree;
        let bounds = win.bounds;
        self.mark_clamped_dirty(bounds);
        Ok(())
    }

    /// Supplies or replaces the pre-rendered client pixel surface for window `id`.
    pub fn set_window_surface(&mut self, id: WindowId, surface: Surface) -> Result<(), UiError> {
        let win = self
            .windows
            .iter_mut()
            .find(|w| w.id == id)
            .ok_or(UiError::WindowNotFound)?;
        win.client_surface = Some(surface);
        let bounds = win.bounds;
        self.mark_clamped_dirty(bounds);
        Ok(())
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
        if focused.is_some() {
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
        let win = self
            .windows
            .iter_mut()
            .find(|w| w.id == window_id)
            .ok_or(UiError::WindowNotFound)?;
        let node = win.tree.get(node_id).ok_or(UiError::NodeNotFound)?;

        let explicit = node.actions.iter().any(|a| a == action);
        let use_role_defaults = node.actions.is_empty();
        let role = node.role;
        let focusable = node.is_focusable();

        match action {
            "focus" => {
                if !focusable {
                    return Err(UiError::UnsupportedAction);
                }
                win.tree.set_focus(node_id);
            }
            "click" => {
                let allowed =
                    explicit || (use_role_defaults && matches!(role, Role::Button | Role::Link));
                if !allowed {
                    return Err(UiError::UnsupportedAction);
                }
                if focusable {
                    win.tree.set_focus(node_id);
                }
            }
            "set_value" => {
                let allowed = explicit || (use_role_defaults && role == Role::TextInput);
                if !allowed {
                    return Err(UiError::UnsupportedAction);
                }
                if focusable {
                    win.tree.set_focus(node_id);
                }
                if let Some(target) = win.tree.get_mut(node_id) {
                    target.value = String::from(arg);
                }
            }
            "submit" => {
                let allowed = explicit
                    || (use_role_defaults
                        && matches!(role, Role::Form | Role::Button | Role::TextInput));
                if !allowed {
                    return Err(UiError::UnsupportedAction);
                }
                if focusable {
                    win.tree.set_focus(node_id);
                }
            }
            _ => return Err(UiError::UnsupportedAction),
        }

        let bounds = win.bounds;
        self.mark_clamped_dirty(bounds);

        Ok(ActionEvent {
            window_id,
            node_id,
            action: String::from(action),
            arg: String::from(arg),
        })
    }

    /// Composites pending changes onto the desktop surface and returns the surface alongside
    /// the drained dirty rectangles from this render pass.
    pub fn render(&mut self) -> (&Surface, &[Rect]) {
        self.last_damage = self.damage.take_damage();
        if self.last_damage.is_empty() {
            return (&self.surface, &self.last_damage);
        }

        self.surface.clear(Color::DESKTOP_BG);
        for win in &self.windows {
            if win.visible {
                render_window_into(&mut self.surface, win, 0, 0);
            }
        }
        self.render_status_bar();

        (&self.surface, &self.last_damage)
    }

    /// Renders and captures ONLY `requested_rect` for visible `window_id`, strictly enforcing
    /// `requested_rect ⊆ authorized_rect ⊆ window.bounds` and desktop bounds.
    ///
    /// To prevent cross-window pixel snooping even when another window overlaps `window_id`,
    /// pixel extraction isolates `window_id` cleanly.
    pub fn capture_authorized_region(
        &mut self,
        window_id: WindowId,
        authorized_rect: Rect,
        requested_rect: Rect,
    ) -> Result<CaptureResult, UiError> {
        let win_pos = self
            .windows
            .iter()
            .position(|w| w.id == window_id && w.visible)
            .ok_or(UiError::WindowNotFound)?;
        let win_bounds = self.windows[win_pos].bounds;

        if requested_rect.is_empty() {
            return Err(UiError::OutOfBounds);
        }
        if !win_bounds.contains_rect(authorized_rect)
            || !authorized_rect.contains_rect(requested_rect)
        {
            return Err(UiError::Unauthorized);
        }
        if !self.surface.bounds().contains_rect(requested_rect) {
            return Err(UiError::OutOfBounds);
        }

        // Keep the composited desktop surface synchronized.
        let _ = self.render();

        // Render ONLY the authorized window into a cropped surface for strict pixel isolation.
        let mut isolated = Surface::new(requested_rect.w, requested_rect.h, Color::DESKTOP_BG);
        let win = &self.windows[win_pos];
        render_window_into(
            &mut isolated,
            win,
            requested_rect.x.saturating_neg(),
            requested_rect.y.saturating_neg(),
        );

        let local = Rect::new(0, 0, requested_rect.w, requested_rect.h);
        let mut result = isolated
            .capture_region(local, Color::DESKTOP_BG)
            .ok_or(UiError::OutOfBounds)?;
        result.rect = requested_rect;
        Ok(result)
    }

    fn mark_clamped_dirty(&mut self, rect: Rect) {
        if let Some(clamped) = rect.intersect(self.surface.bounds()) {
            self.damage.mark_dirty(clamped);
        }
    }

    fn render_status_bar(&mut self) {
        let bar = self.status_bar_rect();
        if bar.is_empty() {
            return;
        }
        self.surface.fill_rect(bar, Color::STATUS_BG);
        self.surface
            .fill_rect(Rect::new(bar.x, bar.y, bar.w, 1), Color::BORDER_INACTIVE);

        let visible_count = self.windows.iter().filter(|w| w.visible).count();
        let active_title = self
            .windows
            .iter()
            .rev()
            .find(|w| w.visible && w.active)
            .map_or("none", |w| w.title.as_str());
        let label = format!("RusticOS | Windows: {visible_count} | Active: {active_title}");
        let text_y = bar
            .y
            .saturating_add_unsigned(bar.h.saturating_sub(GLYPH_HEIGHT) / 2);
        let _ = draw_text(
            &mut self.surface,
            bar.x.saturating_add(8),
            text_y,
            Color::TEXT_MUTED,
            &label,
            Some(bar),
        );
    }
}

fn validate_window_bounds(bounds: Rect) -> Result<(), UiError> {
    let min_w = WindowChrome::BORDER_WIDTH * 2 + 16;
    let min_h = WindowChrome::BORDER_WIDTH * 2 + WindowChrome::TITLE_BAR_HEIGHT + 8;
    if bounds.w < min_w || bounds.h < min_h {
        return Err(UiError::InvalidGeometry);
    }
    let right = i64::from(bounds.x) + i64::from(bounds.w);
    let bottom = i64::from(bounds.y) + i64::from(bounds.h);
    if right > i64::from(i32::MAX) || bottom > i64::from(i32::MAX) {
        return Err(UiError::InvalidGeometry);
    }
    Ok(())
}

fn render_window_into(target: &mut Surface, win: &Window, offset_x: i32, offset_y: i32) {
    let win_rect = Rect::new(
        win.bounds.x.saturating_add(offset_x),
        win.bounds.y.saturating_add(offset_y),
        win.bounds.w,
        win.bounds.h,
    );
    let border_color = if win.active {
        Color::BORDER_ACTIVE
    } else {
        Color::BORDER_INACTIVE
    };
    let title_color = if win.active {
        Color::TITLE_ACTIVE
    } else {
        Color::TITLE_INACTIVE
    };

    target.fill_rect(win_rect, Color::WINDOW_BG);
    target.draw_rect_outline(win_rect, WindowChrome::BORDER_WIDTH, border_color);

    let title_rect = WindowChrome::title_bar_rect(win_rect);
    if !title_rect.is_empty() {
        target.fill_rect(title_rect, title_color);
        let text_y = title_rect
            .y
            .saturating_add_unsigned(title_rect.h.saturating_sub(GLYPH_HEIGHT) / 2);
        let _ = draw_text(
            target,
            title_rect.x.saturating_add(6),
            text_y,
            Color::TEXT_PRIMARY,
            &win.title,
            Some(title_rect),
        );
    }

    let client_rect = WindowChrome::client_rect(win_rect);
    if client_rect.is_empty() {
        return;
    }

    if let Some(ref client_surface) = win.client_surface {
        target.blit(
            client_rect.x,
            client_rect.y,
            client_surface,
            Some(client_rect),
        );
        // Overlay visible focus ring for the focused semantic node, if any.
        if let Some(focused_id) = win.tree.focused_node()
            && let Some(node) = win.tree.get(focused_id)
            && !node.bounds.is_empty()
        {
            let abs_rect = Rect::new(
                client_rect.x.saturating_add(node.bounds.x),
                client_rect.y.saturating_add(node.bounds.y),
                node.bounds.w,
                node.bounds.h,
            );
            if let Some(vis) = abs_rect.intersect(client_rect) {
                target.draw_rect_outline(vis, 2, Color::FOCUS_RING);
            }
        }
        return;
    }

    // Native semantic-first widget rendering directly from the window's SemanticTree.
    for id in win.tree.ordered_ids() {
        let Some(node) = win.tree.get(id) else {
            continue;
        };
        render_semantic_node(target, node, client_rect);
    }
}

fn render_semantic_node(target: &mut Surface, node: &SemanticNode, client_rect: Rect) {
    if node.bounds.is_empty() {
        return;
    }
    let abs_rect = Rect::new(
        client_rect.x.saturating_add(node.bounds.x),
        client_rect.y.saturating_add(node.bounds.y),
        node.bounds.w,
        node.bounds.h,
    );
    let Some(vis) = abs_rect.intersect(client_rect) else {
        return;
    };

    match node.role {
        Role::Button => {
            target.fill_rect(vis, node.bg_color.unwrap_or(Color::BUTTON_BG));
            target.draw_rect_outline(vis, 1, Color::BORDER_ACTIVE);
            let label = if !node.text.is_empty() {
                node.text.as_str()
            } else {
                node.name.as_str()
            };
            let ty = abs_rect
                .y
                .saturating_add_unsigned(abs_rect.h.saturating_sub(GLYPH_HEIGHT) / 2);
            let _ = draw_text(
                target,
                abs_rect.x.saturating_add(6),
                ty,
                node.fg_color,
                label,
                Some(vis),
            );
        }
        Role::TextInput => {
            target.fill_rect(vis, node.bg_color.unwrap_or(Color::INPUT_BG));
            target.draw_rect_outline(vis, 1, Color::BORDER_INACTIVE);
            let (display_text, fg) = if !node.value.is_empty() {
                (node.value.as_str(), node.fg_color)
            } else if !node.text.is_empty() {
                (node.text.as_str(), node.fg_color)
            } else {
                (node.name.as_str(), Color::TEXT_MUTED)
            };
            let ty = abs_rect
                .y
                .saturating_add_unsigned(abs_rect.h.saturating_sub(GLYPH_HEIGHT) / 2);
            let _ = draw_text(
                target,
                abs_rect.x.saturating_add(4),
                ty,
                fg,
                display_text,
                Some(vis),
            );
        }
        Role::StatusBar => {
            target.fill_rect(vis, node.bg_color.unwrap_or(Color::STATUS_BG));
            let label = if !node.text.is_empty() {
                node.text.as_str()
            } else {
                node.name.as_str()
            };
            let ty = abs_rect
                .y
                .saturating_add_unsigned(abs_rect.h.saturating_sub(GLYPH_HEIGHT) / 2);
            let _ = draw_text(
                target,
                abs_rect.x.saturating_add(4),
                ty,
                node.fg_color,
                label,
                Some(vis),
            );
        }
        Role::Link => {
            if let Some(bg) = node.bg_color {
                target.fill_rect(vis, bg);
            }
            let label = if !node.text.is_empty() {
                node.text.as_str()
            } else {
                node.name.as_str()
            };
            let tx = abs_rect.x.saturating_add(2);
            let ty = abs_rect.y.saturating_add(2);
            let stats = draw_text(target, tx, ty, node.fg_color, label, Some(vis));
            if stats.width > 0 {
                let underline = Rect::new(
                    tx,
                    ty.saturating_add_unsigned(GLYPH_HEIGHT.saturating_sub(2)),
                    stats.width,
                    1,
                );
                if let Some(ul_vis) = underline.intersect(vis) {
                    target.fill_rect(ul_vis, node.fg_color);
                }
            }
        }
        Role::Heading | Role::Paragraph | Role::ListItem | Role::Label => {
            if let Some(bg) = node.bg_color {
                target.fill_rect(vis, bg);
            }
            let label = if !node.text.is_empty() {
                node.text.as_str()
            } else {
                node.name.as_str()
            };
            let _ = draw_text(
                target,
                abs_rect.x.saturating_add(2),
                abs_rect.y.saturating_add(2),
                node.fg_color,
                label,
                Some(vis),
            );
        }
        Role::Window | Role::Document | Role::List | Role::Container | Role::Image | Role::Form => {
            if let Some(bg) = node.bg_color {
                target.fill_rect(vis, bg);
            }
            if !node.text.is_empty() {
                let _ = draw_text(
                    target,
                    abs_rect.x.saturating_add(2),
                    abs_rect.y.saturating_add(2),
                    node.fg_color,
                    &node.text,
                    Some(vis),
                );
            }
        }
    }

    if node.focused {
        target.draw_rect_outline(vis, 2, Color::FOCUS_RING);
    }
}
