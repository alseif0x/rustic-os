// SPDX-License-Identifier: Apache-2.0
//! Multi-window semantic-first compositor, window chrome rendering, action dispatch,
//! and strictly bounded authorized visual capture (`ADR-0006`, `R09`).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::color::Color;
use crate::font::{GLYPH_HEIGHT, GLYPH_WIDTH, draw_text};
use crate::input::{
    ABS_MAX, CURSOR_H, CURSOR_W, InputEvent, KEY_LEFTALT, KEY_LEFTCTRL, KEY_LEFTSHIFT,
    KEY_RIGHTALT, KEY_RIGHTCTRL, KEY_RIGHTSHIFT, KeyKind, Modifiers, MouseButton, PointerState,
    draw_cursor, evdev_key_to_kind,
};
use crate::semantic::{NodeId, Role, SemanticNode, SemanticTree, WindowId};
use crate::surface::{CaptureResult, DamageTracker, Rect, Surface};

const TASKBAR_PILL_START_X: i32 = 84;
const TASKBAR_PILL_WIDTH: u32 = 120;
const TASKBAR_PILL_GAP: i32 = 4;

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
    /// Active close button fill color (`#D9534F`).
    pub const CLOSE_BUTTON_ACTIVE: Color = Color::rgb(0xD9, 0x53, 0x4F);
    /// Inactive close button fill color (muted gray).
    pub const CLOSE_BUTTON_INACTIVE: Color = Color::rgb(0x52, 0x5F, 0x6E);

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

    /// Computes the `[X]` close button rectangle inside the window's title bar.
    pub const fn close_button_rect(window_bounds: Rect) -> Rect {
        let title_bar = Self::title_bar_rect(window_bounds);
        if title_bar.w < 4 || title_bar.h < 4 {
            return Rect::new(title_bar.x, title_bar.y, 0, 0);
        }
        let btn_w = if title_bar.w >= 22 {
            18
        } else {
            title_bar.w.saturating_sub(2)
        };
        let btn_h = if title_bar.h >= 21 {
            18
        } else {
            title_bar.h.saturating_sub(2)
        };
        let raw_x = title_bar.right().saturating_sub(btn_w as i32 + 2);
        let x = if raw_x < title_bar.x {
            title_bar.x
        } else {
            raw_x
        };
        let y = title_bar
            .y
            .saturating_add_unsigned(title_bar.h.saturating_sub(btn_h) / 2);
        Rect::new(x, y, btn_w, btn_h)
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

/// Structured outcome emitted by [`Desktop::handle_input`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DesktopOutcome {
    Action(ActionEvent),
    WindowClosed(WindowId),
    WindowMoved { id: WindowId, x: i32, y: i32 },
    WindowActivated(WindowId),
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
    pointer: PointerState,
    modifiers: Modifiers,
    drag: Option<(WindowId, i32, i32)>,
    cursor_prev_rect: Option<Rect>,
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
            pointer: PointerState::default(),
            modifiers: Modifiers::default(),
            drag: None,
            cursor_prev_rect: None,
        }
    }

    /// Returns the current software pointer state.
    pub const fn pointer(&self) -> PointerState {
        self.pointer
    }

    /// Returns the current keyboard modifier state.
    pub const fn modifiers(&self) -> Modifiers {
        self.modifiers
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
        if self.drag.is_some_and(|(drag_id, _, _)| drag_id == id) {
            self.drag = None;
        }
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

    /// Moves window `id` to `(x, y)`, clamping so its title bar stays reachable on screen.
    pub fn move_window(&mut self, id: WindowId, x: i32, y: i32) -> Result<(), UiError> {
        let pos = self
            .windows
            .iter()
            .position(|w| w.id == id)
            .ok_or(UiError::WindowNotFound)?;
        let max_x = self.surface.width().saturating_sub(40) as i32;
        let max_y = self.surface.height().saturating_sub(48) as i32;
        let clamped_x = x.clamp(0, max_x);
        let clamped_y = y.clamp(0, max_y);
        let old_bounds = self.windows[pos].bounds;
        if old_bounds.x == clamped_x && old_bounds.y == clamped_y {
            return Ok(());
        }
        self.windows[pos].bounds.x = clamped_x;
        self.windows[pos].bounds.y = clamped_y;
        let new_bounds = self.windows[pos].bounds;
        self.mark_clamped_dirty(old_bounds);
        self.mark_clamped_dirty(new_bounds);
        Ok(())
    }

    /// Returns the taskbar pill rectangle for open window `id`, if visible in the bottom bar.
    pub fn taskbar_pill_rect(&self, id: WindowId) -> Option<Rect> {
        self.taskbar_pills()
            .into_iter()
            .find(|&(win_id, _)| win_id == id)
            .map(|(_, rect)| rect)
    }

    /// Processes a normalized pointer or keyboard [`InputEvent`], updating focus, window drag,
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
            InputEvent::PointerButton {
                button: MouseButton::Left,
                pressed: true,
            } => {
                self.pointer.left_down = true;
                self.pointer.visible = true;
                self.mark_cursor_dirty();
                let (px, py) = (self.pointer.x, self.pointer.y);

                // 1. Check taskbar window pills along the bottom status bar.
                if self.status_bar_rect().contains_point(px, py) {
                    for (win_id, pill_rect) in self.taskbar_pills() {
                        if pill_rect.contains_point(px, py) {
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
                    .find(|w| w.visible && w.bounds.contains_point(px, py))
                    .map(|w| (w.id, w.bounds));

                if let Some((win_id, win_bounds)) = hit {
                    if WindowChrome::close_button_rect(win_bounds).contains_point(px, py) {
                        if self.close_window(win_id).is_ok() {
                            outcomes.push(DesktopOutcome::Action(ActionEvent {
                                window_id: win_id,
                                node_id: 0,
                                action: String::from("close"),
                                arg: String::new(),
                            }));
                            outcomes.push(DesktopOutcome::WindowClosed(win_id));
                        }
                    } else if WindowChrome::title_bar_rect(win_bounds).contains_point(px, py) {
                        if self.activate_window(win_id).is_ok() {
                            self.drag = Some((
                                win_id,
                                px.saturating_sub(win_bounds.x),
                                py.saturating_sub(win_bounds.y),
                            ));
                            outcomes.push(DesktopOutcome::WindowActivated(win_id));
                        }
                    } else {
                        let was_active = self.active_window_id() == Some(win_id);
                        if self.activate_window(win_id).is_ok() && !was_active {
                            outcomes.push(DesktopOutcome::WindowActivated(win_id));
                        }
                        let client = WindowChrome::client_rect(win_bounds);
                        if client.contains_point(px, py) {
                            let cx = px.saturating_sub(client.x);
                            let cy = py.saturating_sub(client.y);
                            let hit_node = self
                                .window(win_id)
                                .and_then(|w| hit_test_node(&w.tree, cx, cy));
                            if let Some(node_id) = hit_node {
                                let mut focus_updated = false;
                                if let Some(win) = self.windows.iter_mut().find(|w| w.id == win_id)
                                    && win.tree.set_focus(node_id)
                                {
                                    focus_updated = true;
                                }
                                if focus_updated {
                                    self.mark_clamped_dirty(win_bounds);
                                }
                                outcomes.push(DesktopOutcome::Action(ActionEvent {
                                    window_id: win_id,
                                    node_id,
                                    action: String::from("click"),
                                    arg: String::new(),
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
                self.drag = None;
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
                    KEY_LEFTALT | KEY_RIGHTALT => {
                        self.modifiers.alt = pressed;
                        return outcomes;
                    }
                    _ => {}
                }
                if !pressed {
                    return outcomes;
                }
                let Some(win_id) = self.active_window_id() else {
                    return outcomes;
                };
                let Some(kind) = evdev_key_to_kind(code, self.modifiers.shift) else {
                    return outcomes;
                };
                match kind {
                    KeyKind::Tab => {
                        if let Ok(Some(focused_id)) = self.focus_next(win_id) {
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
                    | KeyKind::Up
                    | KeyKind::Down
                    | KeyKind::Left
                    | KeyKind::Right => {
                        let label = match kind {
                            KeyKind::Escape => "Escape",
                            KeyKind::Up => "Up",
                            KeyKind::Down => "Down",
                            KeyKind::Left => "Left",
                            KeyKind::Right => "Right",
                            _ => "",
                        };
                        let node_id = self
                            .window(win_id)
                            .and_then(|w| w.tree.focused_node())
                            .unwrap_or(0);
                        outcomes.push(DesktopOutcome::Action(ActionEvent {
                            window_id: win_id,
                            node_id,
                            action: String::from("key"),
                            arg: String::from(label),
                        }));
                    }
                }
            }
        }
        outcomes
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
        if self.pointer.visible {
            draw_cursor(&mut self.surface, self.pointer.x, self.pointer.y);
            self.cursor_prev_rect = Some(Rect::new(
                self.pointer.x,
                self.pointer.y,
                CURSOR_W,
                CURSOR_H,
            ));
        } else {
            self.cursor_prev_rect = None;
        }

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

    fn mark_cursor_dirty(&mut self) {
        if let Some(prev) = self.cursor_prev_rect {
            self.mark_clamped_dirty(prev);
        }
        if self.pointer.visible {
            self.mark_clamped_dirty(Rect::new(
                self.pointer.x,
                self.pointer.y,
                CURSOR_W,
                CURSOR_H,
            ));
        }
    }

    fn update_pointer_pos(&mut self, px: i32, py: i32, outcomes: &mut Vec<DesktopOutcome>) {
        if let Some(prev) = self.cursor_prev_rect {
            self.mark_clamped_dirty(prev);
        }
        self.pointer.x = px;
        self.pointer.y = py;
        self.pointer.visible = true;
        self.mark_clamped_dirty(Rect::new(px, py, CURSOR_W, CURSOR_H));

        if let Some((win_id, off_x, off_y)) = self.drag {
            let target_x = px.saturating_sub(off_x);
            let target_y = py.saturating_sub(off_y);
            if self.move_window(win_id, target_x, target_y).is_ok()
                && let Some(win) = self.window(win_id)
            {
                outcomes.push(DesktopOutcome::WindowMoved {
                    id: win_id,
                    x: win.bounds.x,
                    y: win.bounds.y,
                });
            }
        }
    }

    fn taskbar_pills(&self) -> Vec<(WindowId, Rect)> {
        let bar = self.status_bar_rect();
        if bar.is_empty() || bar.h < 4 {
            return Vec::new();
        }
        let mut ids: Vec<WindowId> = self.windows.iter().map(|w| w.id).collect();
        ids.sort_unstable();
        let pill_h = bar.h.saturating_sub(4);
        let pill_y = bar.y.saturating_add(2);
        let mut x = bar.x.saturating_add(TASKBAR_PILL_START_X);
        let mut pills = Vec::with_capacity(ids.len());
        for id in ids {
            let right = x.saturating_add_unsigned(TASKBAR_PILL_WIDTH);
            if right > bar.right() {
                break;
            }
            pills.push((id, Rect::new(x, pill_y, TASKBAR_PILL_WIDTH, pill_h)));
            x = right.saturating_add(TASKBAR_PILL_GAP);
        }
        pills
    }

    fn render_status_bar(&mut self) {
        let bar = self.status_bar_rect();
        if bar.is_empty() {
            return;
        }
        self.surface.fill_rect(bar, Color::STATUS_BG);
        self.surface
            .fill_rect(Rect::new(bar.x, bar.y, bar.w, 1), Color::BORDER_INACTIVE);

        let text_y = bar
            .y
            .saturating_add_unsigned(bar.h.saturating_sub(GLYPH_HEIGHT) / 2);
        let _ = draw_text(
            &mut self.surface,
            bar.x.saturating_add(8),
            text_y,
            Color::TEXT_PRIMARY,
            "RusticOS",
            Some(bar),
        );

        if self.windows.is_empty() {
            let _ = draw_text(
                &mut self.surface,
                bar.x.saturating_add(TASKBAR_PILL_START_X),
                text_y,
                Color::TEXT_MUTED,
                "| Ready",
                Some(bar),
            );
            return;
        }

        let pills = self.taskbar_pills();
        for (win_id, pill_rect) in pills {
            let Some(win) = self.windows.iter().find(|w| w.id == win_id) else {
                continue;
            };
            let (fill, border, fg) = if win.active {
                (
                    Color::TITLE_ACTIVE,
                    Color::BORDER_ACTIVE,
                    Color::TEXT_PRIMARY,
                )
            } else {
                (
                    Color::TITLE_INACTIVE,
                    Color::BORDER_INACTIVE,
                    Color::TEXT_MUTED,
                )
            };
            self.surface.fill_rect(pill_rect, fill);
            self.surface.draw_rect_outline(pill_rect, 1, border);
            let clip = Rect::new(
                pill_rect.x.saturating_add(4),
                pill_rect.y,
                pill_rect.w.saturating_sub(8),
                pill_rect.h,
            );
            if !clip.is_empty() {
                let pill_text_y = pill_rect
                    .y
                    .saturating_add_unsigned(pill_rect.h.saturating_sub(GLYPH_HEIGHT) / 2);
                let _ = draw_text(
                    &mut self.surface,
                    pill_rect.x.saturating_add(6),
                    pill_text_y,
                    fg,
                    &win.title,
                    Some(clip),
                );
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
        let close_rect = WindowChrome::close_button_rect(win_rect);
        let title_clip_w = if !close_rect.is_empty() && close_rect.x > title_rect.x {
            (close_rect.x - title_rect.x) as u32
        } else {
            title_rect.w
        };
        let title_clip = Rect::new(title_rect.x, title_rect.y, title_clip_w, title_rect.h);
        let text_y = title_rect
            .y
            .saturating_add_unsigned(title_rect.h.saturating_sub(GLYPH_HEIGHT) / 2);
        if !title_clip.is_empty() {
            let _ = draw_text(
                target,
                title_rect.x.saturating_add(6),
                text_y,
                Color::TEXT_PRIMARY,
                &win.title,
                Some(title_clip),
            );
        }
        if !close_rect.is_empty() {
            let close_bg = if win.active {
                WindowChrome::CLOSE_BUTTON_ACTIVE
            } else {
                WindowChrome::CLOSE_BUTTON_INACTIVE
            };
            target.fill_rect(close_rect, close_bg);
            let gx = close_rect
                .x
                .saturating_add_unsigned(close_rect.w.saturating_sub(GLYPH_WIDTH) / 2);
            let gy = close_rect
                .y
                .saturating_add_unsigned(close_rect.h.saturating_sub(GLYPH_HEIGHT) / 2);
            let _ = draw_text(target, gx, gy, Color::WHITE, "X", Some(close_rect));
        }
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
