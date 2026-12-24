// SPDX-License-Identifier: Apache-2.0
//! Multi-window semantic-first compositor, window chrome rendering, action dispatch,
//! and strictly bounded authorized visual capture (`ADR-0006`, `R09`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::color::Color;
use crate::font::{GLYPH_HEIGHT, GLYPH_WIDTH, draw_text, measure_text};
use crate::input::{
    ABS_MAX, CURSOR_H, CURSOR_W, DeadKey, InputEvent, KEY_LEFTALT, KEY_LEFTCTRL, KEY_LEFTSHIFT,
    KEY_RIGHTALT, KEY_RIGHTCTRL, KEY_RIGHTSHIFT, KeyKind, Keymap, Modifiers, MouseButton,
    PointerState, draw_cursor, translate_key,
};
use crate::semantic::{NodeId, Role, SemanticNode, SemanticTree, WindowId};
use crate::surface::{CaptureResult, DamageTracker, Rect, Surface};

/// Minimum outer window width in pixels enforced during resizing.
pub const MIN_WINDOW_WIDTH: u32 = 160;
/// Minimum outer window height in pixels enforced during resizing.
pub const MIN_WINDOW_HEIGHT: u32 = 100;

/// Clickable desktop taskbar launcher button definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LauncherButton {
    pub id: &'static str,
    pub label: &'static str,
    pub x: i32,
    pub w: u32,
}

/// Maximum UTF-8 bytes stored in the desktop clipboard.
pub const MAX_CLIPBOARD_BYTES: usize = 4096;
/// Maximum active on-screen desktop toast notifications.
pub const MAX_NOTIFICATIONS: usize = 4;

/// Global desktop visual theme (`dark` or `light`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ThemeMode {
    #[default]
    Dark,
    Light,
}

impl ThemeMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
        }
    }

    pub const fn desktop_bg(self) -> Color {
        match self {
            Self::Dark => Color::DESKTOP_BG,
            Self::Light => Color::rgb(0xE6, 0xEC, 0xF5),
        }
    }

    pub const fn status_bg(self) -> Color {
        match self {
            Self::Dark => Color::STATUS_BG,
            Self::Light => Color::rgb(0xD0, 0xDA, 0xE8),
        }
    }

    pub const fn toast_bg(self) -> Color {
        match self {
            Self::Dark => Color::rgb(0x1E, 0x29, 0x3B),
            Self::Light => Color::rgb(0xFF, 0xFF, 0xFF),
        }
    }

    pub const fn toast_fg(self) -> Color {
        match self {
            Self::Dark => Color::WHITE,
            Self::Light => Color::rgb(0x0F, 0x17, 0x2A),
        }
    }

    pub const fn status_fg(self) -> Color {
        match self {
            Self::Dark => Color::TEXT_MUTED,
            Self::Light => Color::rgb(0x1E, 0x29, 0x3B),
        }
    }
}

/// Clickable desktop system-tray button anchored to the right side of the status bar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrayButton {
    pub id: &'static str,
    pub label: &'static str,
    pub right_offset: u32,
    pub w: u32,
    pub bg: Color,
}

/// Built-in right-aligned taskbar system-tray buttons
/// (`[Kb]`, `[Vol]`, `[USB]`, `[Set]`, `[Lock]`, `[Pwr]`).
pub const SYSTEM_TRAY_BUTTONS: [TrayButton; 6] = [
    TrayButton {
        id: "power",
        label: "Pwr",
        right_offset: 4,
        w: 38,
        bg: Color::rgb(0xB8, 0x3B, 0x4A),
    },
    TrayButton {
        id: "lock",
        label: "Lock",
        right_offset: 46,
        w: 44,
        bg: Color::rgb(0x8F, 0x5A, 0x18),
    },
    TrayButton {
        id: "settings",
        label: "Set",
        right_offset: 94,
        w: 38,
        bg: Color::rgb(0x2D, 0x74, 0xC4),
    },
    TrayButton {
        id: "eject_usb",
        label: "USB",
        right_offset: 136,
        w: 34,
        bg: Color::rgb(0x1E, 0x7A, 0x7A),
    },
    TrayButton {
        id: "volume",
        label: "Vol",
        right_offset: 174,
        w: 34,
        bg: Color::rgb(0x4A, 0x5B, 0x8F),
    },
    TrayButton {
        id: "keymap",
        label: "Kb",
        right_offset: 212,
        w: 28,
        bg: Color::rgb(0x3E, 0x52, 0x6A),
    },
];

const SYSTEM_TRAY_TOTAL_W: u32 = 244;

/// On-screen desktop toast notification rendered in the top-right corner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesktopNotification {
    pub id: u64,
    pub title: String,
    pub body: String,
}

/// Locked desktop taskbar launcher buttons rendered on the left side of the status bar.
pub const LAUNCHER_BUTTONS: [LauncherButton; 8] = [
    LauncherButton {
        id: "terminal",
        label: "Terminal",
        x: 4,
        w: 80,
    },
    LauncherButton {
        id: "browser",
        label: "Browser",
        x: 88,
        w: 74,
    },
    LauncherButton {
        id: "files",
        label: "Files",
        x: 166,
        w: 60,
    },
    LauncherButton {
        id: "notes",
        label: "Editor",
        x: 230,
        w: 60,
    },
    LauncherButton {
        id: "guard",
        label: "Guard",
        x: 294,
        w: 60,
    },
    LauncherButton {
        id: "ai",
        label: "AI",
        x: 358,
        w: 40,
    },
    LauncherButton {
        id: "store",
        label: "Store",
        x: 402,
        w: 54,
    },
    LauncherButton {
        id: "sysmon",
        label: "SysMon",
        x: 460,
        w: 60,
    },
];

const TASKBAR_PILL_START_X: i32 = 528;
const TASKBAR_PILL_WIDTH: u32 = 116;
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

    /// Computes the title-bar maximize/restore button rectangle (`[+]`, 18x18) left of `[X]`.
    pub const fn maximize_button_rect(window_bounds: Rect) -> Rect {
        let close = Self::close_button_rect(window_bounds);
        if close.is_empty() || close.x < window_bounds.x + 26 {
            return Rect::new(0, 0, 0, 0);
        }
        Rect::new(close.x - close.w as i32 - 4, close.y, close.w, close.h)
    }

    /// Computes the title-bar minimize button rectangle (`[_]`, 18x18) left of `[+]`.
    pub const fn minimize_button_rect(window_bounds: Rect) -> Rect {
        let max = Self::maximize_button_rect(window_bounds);
        if max.is_empty() || max.x < window_bounds.x + 26 {
            return Rect::new(0, 0, 0, 0);
        }
        Rect::new(max.x - max.w as i32 - 4, max.y, max.w, max.h)
    }

    /// Computes the bottom-right interactive resize handle rectangle (`14x14`) inside `window_bounds`.
    pub const fn resize_handle_rect(window_bounds: Rect) -> Rect {
        let handle_w = if window_bounds.w < 14 {
            window_bounds.w
        } else {
            14
        };
        let handle_h = if window_bounds.h < 14 {
            window_bounds.h
        } else {
            14
        };
        Rect::new(
            window_bounds.right().saturating_sub(handle_w as i32),
            window_bounds.bottom().saturating_sub(handle_h as i32),
            handle_w,
            handle_h,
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

/// Directional window snapping mode triggered by `Alt+Arrow` shortcuts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowSnap {
    Left,
    Right,
    Maximize,
    Restore,
}

/// Structured outcome emitted by [`Desktop::handle_input`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DesktopOutcome {
    Action(ActionEvent),
    WindowClosed(WindowId),
    WindowMoved { id: WindowId, x: i32, y: i32 },
    WindowResized { id: WindowId, w: u32, h: u32 },
    WindowActivated(WindowId),
    LaunchRequested(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DragMode {
    Move {
        id: WindowId,
        off_x: i32,
        off_y: i32,
    },
    Resize {
        id: WindowId,
        start_px: i32,
        start_py: i32,
        start_w: u32,
        start_h: u32,
    },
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
    pub restore_bounds: Option<Rect>,
    pub tree: SemanticTree,
    pub client_surface: Option<Surface>,
}

impl Window {
    /// Returns this window's client content rectangle in desktop coordinates.
    pub const fn client_rect(&self) -> Rect {
        WindowChrome::client_rect(self.bounds)
    }
}

/// Built-in desktop right-click context menu item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DesktopMenuItem {
    pub id: &'static str,
    pub label: &'static str,
}

/// Native right-click wallpaper context menu items.
pub const DESKTOP_CONTEXT_ITEMS: [DesktopMenuItem; 6] = [
    DesktopMenuItem {
        id: "terminal",
        label: "New Terminal",
    },
    DesktopMenuItem {
        id: "files",
        label: "Open Files",
    },
    DesktopMenuItem {
        id: "launcher",
        label: "Spotlight (Alt+Space)",
    },
    DesktopMenuItem {
        id: "toggle_theme",
        label: "Toggle Dark / Light",
    },
    DesktopMenuItem {
        id: "settings",
        label: "Settings",
    },
    DesktopMenuItem {
        id: "screenshot",
        label: "Take Screenshot (PrtSc)",
    },
];

const CTX_MENU_W: u32 = 204;
const CTX_MENU_ROW_H: u32 = 26;
const CTX_MENU_PAD: u32 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DesktopContextMenu {
    rect: Rect,
}

impl DesktopContextMenu {
    fn at(px: i32, py: i32, desktop_w: u32, desktop_h: u32) -> Self {
        let total_h = (DESKTOP_CONTEXT_ITEMS.len() as u32) * CTX_MENU_ROW_H + CTX_MENU_PAD * 2;
        let max_x = desktop_w.saturating_sub(CTX_MENU_W + 4) as i32;
        let max_y = desktop_h.saturating_sub(WindowChrome::STATUS_BAR_HEIGHT + total_h + 4) as i32;
        let x = px.clamp(4, max_x.max(4));
        let y = py.clamp(4, max_y.max(4));
        Self {
            rect: Rect::new(x, y, CTX_MENU_W, total_h),
        }
    }

    fn item_rect(&self, idx: usize) -> Rect {
        Rect::new(
            self.rect.x + CTX_MENU_PAD as i32,
            self.rect.y + CTX_MENU_PAD as i32 + (idx as i32) * (CTX_MENU_ROW_H as i32),
            self.rect.w.saturating_sub(CTX_MENU_PAD * 2),
            CTX_MENU_ROW_H,
        )
    }

    fn hit_item(&self, px: i32, py: i32) -> Option<&'static str> {
        for (idx, item) in DESKTOP_CONTEXT_ITEMS.iter().enumerate() {
            if self.item_rect(idx).contains_point(px, py) {
                return Some(item.id);
            }
        }
        None
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AltTabState {
    order: Vec<WindowId>,
    index: usize,
    original: Option<WindowId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TrayPopup {
    Volume,
    Calendar,
}

const VOL_POPUP_W: u32 = 212;
const VOL_POPUP_H: u32 = 114;
const CAL_POPUP_W: u32 = 236;
const CAL_POPUP_H: u32 = 216;
const CLOCK_PILL_W: u32 = 52;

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
    keymap: Keymap,
    dead_key: Option<DeadKey>,
    drag: Option<DragMode>,
    cursor_prev_rect: Option<Rect>,
    clipboard: String,
    theme: ThemeMode,
    notifications: Vec<DesktopNotification>,
    next_notification_id: u64,
    status_text: String,
    alt_tab: Option<AltTabState>,
    context_menu: Option<DesktopContextMenu>,
    tray_popup: Option<TrayPopup>,
    volume_pct: u8,
    last_unmuted_volume: u8,
    cal_year: u16,
    cal_month: u8,
    cal_day: u8,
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
            keymap: Keymap::Us,
            dead_key: None,
            drag: None,
            cursor_prev_rect: None,
            clipboard: String::new(),
            theme: ThemeMode::Dark,
            notifications: Vec::new(),
            next_notification_id: 1,
            status_text: String::new(),
            alt_tab: None,
            context_menu: None,
            tray_popup: None,
            volume_pct: 80,
            last_unmuted_volume: 80,
            cal_year: 2026,
            cal_month: 12,
            cal_day: 24,
        }
    }

    /// Returns whether the centered `Alt+Tab` window switcher HUD is currently visible.
    pub const fn alt_tab_active(&self) -> bool {
        self.alt_tab.is_some()
    }

    /// Returns whether the native desktop wallpaper right-click menu is currently open.
    pub const fn context_menu_open(&self) -> bool {
        self.context_menu.is_some()
    }

    /// Returns the bounds of the currently open desktop context menu, if any.
    pub const fn context_menu_rect(&self) -> Option<Rect> {
        match self.context_menu {
            Some(menu) => Some(menu.rect),
            None => None,
        }
    }

    /// Returns the active desktop visual theme (`ThemeMode::Dark` or `ThemeMode::Light`).
    pub const fn theme(&self) -> ThemeMode {
        self.theme
    }

    /// Switches the active desktop visual theme and repaints the full desktop surface.
    pub fn set_theme(&mut self, theme: ThemeMode) {
        self.theme = theme;
        self.damage.mark_dirty(self.surface.bounds());
    }

    /// Updates the right-side desktop status bar text (e.g. `user | V:OK | HH:MM TZ`).
    pub fn set_status_text(&mut self, text: &str) {
        let trimmed: String = text
            .chars()
            .filter(|&c| !matches!(c, '\r' | '\n' | '\0'))
            .take(64)
            .collect();
        if trimmed != self.status_text {
            self.status_text = trimmed;
            let bar = self.status_bar_rect();
            self.mark_clamped_dirty(bar);
        }
    }

    /// Returns the active desktop status bar text.
    pub fn status_text(&self) -> &str {
        &self.status_text
    }

    /// Updates live volume percentage (`0..=100`) and local calendar `(year, month, day)` used
    /// by the interactive taskbar Volume and Calendar popups.
    pub fn set_tray_telemetry(&mut self, volume_pct: Option<u8>, ymd: Option<(u16, u8, u8)>) {
        let mut changed = false;
        if let Some(v) = volume_pct {
            let clamped = v.min(100);
            if clamped != self.volume_pct {
                self.volume_pct = clamped;
                if clamped > 0 {
                    self.last_unmuted_volume = clamped;
                }
                changed = true;
            }
        }
        if let Some((y, m, d)) = ymd
            && (1970..=2999).contains(&y)
            && (1..=12).contains(&m)
            && (1..=days_in_month(y, m)).contains(&d)
            && (y != self.cal_year || m != self.cal_month || d != self.cal_day)
        {
            self.cal_year = y;
            self.cal_month = m;
            self.cal_day = d;
            changed = true;
        }
        if changed && let Some(rect) = self.active_tray_popup_rect() {
            self.mark_clamped_dirty(rect);
        }
    }

    /// Returns the name of the currently open taskbar popup (`"volume"` or `"calendar"`).
    pub const fn active_tray_popup(&self) -> Option<&'static str> {
        match self.tray_popup {
            Some(TrayPopup::Volume) => Some("volume"),
            Some(TrayPopup::Calendar) => Some("calendar"),
            None => None,
        }
    }

    /// Returns the current volume percentage tracked for the Volume tray popup.
    pub const fn tray_volume_pct(&self) -> u8 {
        self.volume_pct
    }

    /// Returns the currently displayed `(year, month, day)` for the Calendar tray popup.
    pub const fn tray_calendar_date(&self) -> (u16, u8, u8) {
        (self.cal_year, self.cal_month, self.cal_day)
    }

    /// Returns the clickable taskbar clock rectangle directly to the left of the system tray.
    pub fn clock_rect(&self) -> Option<Rect> {
        let bar = self.status_bar_rect();
        if bar.is_empty() || bar.h < 4 || bar.w < SYSTEM_TRAY_TOTAL_W + 420 {
            return None;
        }
        let tray_left = bar.right().saturating_sub(SYSTEM_TRAY_TOTAL_W as i32);
        let x = tray_left.saturating_sub(CLOCK_PILL_W as i32 + 4);
        if x < bar.x + TASKBAR_PILL_START_X {
            return None;
        }
        Some(Rect::new(
            x,
            bar.y.saturating_add(2),
            CLOCK_PILL_W,
            bar.h.saturating_sub(4),
        ))
    }

    /// Returns the bounding rectangle of the Volume tray popup when open (or its anchored box).
    pub fn volume_popup_rect(&self) -> Option<Rect> {
        let bar = self.status_bar_rect();
        let vol_btn = self.tray_button_rect("volume")?;
        let center_x = vol_btn.x + (vol_btn.w as i32 / 2);
        let max_x = self.surface.width().saturating_sub(VOL_POPUP_W + 6) as i32;
        let x = (center_x - (VOL_POPUP_W as i32 / 2)).clamp(6, max_x.max(6));
        let y = bar.y.saturating_sub(VOL_POPUP_H as i32 + 6).max(6);
        Some(Rect::new(x, y, VOL_POPUP_W, VOL_POPUP_H))
    }

    /// Returns the clickable rectangle of `"vol_down"`, `"vol_mute"`, or `"vol_up"` inside the
    /// Volume tray popup.
    pub fn volume_popup_button_rect(&self, id: &str) -> Option<Rect> {
        let r = self.volume_popup_rect()?;
        let by = r.y + 72;
        let bh = 30;
        match id {
            "vol_down" => Some(Rect::new(r.x + 12, by, 56, bh)),
            "vol_mute" => Some(Rect::new(r.x + 74, by, 64, bh)),
            "vol_up" => Some(Rect::new(r.x + 144, by, 56, bh)),
            _ => None,
        }
    }

    /// Returns the anchored bounding rectangle of the monthly Calendar tray popup.
    pub fn calendar_popup_rect(&self) -> Option<Rect> {
        let bar = self.status_bar_rect();
        let anchor_right = self
            .clock_rect()
            .map(|c| c.right())
            .unwrap_or(bar.right() - 8);
        let max_x = self.surface.width().saturating_sub(CAL_POPUP_W + 6) as i32;
        let x = (anchor_right - CAL_POPUP_W as i32).clamp(6, max_x.max(6));
        let y = bar.y.saturating_sub(CAL_POPUP_H as i32 + 6).max(6);
        Some(Rect::new(x, y, CAL_POPUP_W, CAL_POPUP_H))
    }

    fn active_tray_popup_rect(&self) -> Option<Rect> {
        match self.tray_popup {
            Some(TrayPopup::Volume) => self.volume_popup_rect(),
            Some(TrayPopup::Calendar) => self.calendar_popup_rect(),
            None => None,
        }
    }

    fn dismiss_tray_popup(&mut self) -> bool {
        if let Some(rect) = self.active_tray_popup_rect() {
            self.tray_popup = None;
            self.mark_clamped_dirty(rect);
            self.mark_clamped_dirty(self.status_bar_rect());
            true
        } else {
            self.tray_popup = None;
            false
        }
    }

    /// Returns the desktop rectangle of a right-aligned system-tray button
    /// (`"keymap"`, `"volume"`, `"eject_usb"`, `"settings"`, `"lock"`, `"power"`).
    pub fn tray_button_rect(&self, id: &str) -> Option<Rect> {
        let btn = SYSTEM_TRAY_BUTTONS.iter().find(|b| b.id == id)?;
        let bar = self.status_bar_rect();
        if bar.is_empty() || bar.h < 4 || bar.w < SYSTEM_TRAY_TOTAL_W + 420 {
            return None;
        }
        let x = bar
            .right()
            .saturating_sub((btn.right_offset + btn.w) as i32);
        if x < bar.x + TASKBAR_PILL_START_X {
            return None;
        }
        Some(Rect::new(
            x,
            bar.y.saturating_add(2),
            btn.w,
            bar.h.saturating_sub(4),
        ))
    }

    /// Pushes a bounded on-screen toast notification onto the top-right desktop overlay.
    pub fn push_notification(&mut self, title: String, body: String) -> u64 {
        let id = self.next_notification_id;
        self.next_notification_id = self.next_notification_id.saturating_add(1);
        if self.notifications.len() >= MAX_NOTIFICATIONS {
            self.notifications.remove(0);
        }
        self.notifications
            .push(DesktopNotification { id, title, body });
        self.damage.mark_dirty(self.surface.bounds());
        id
    }

    /// Clears all active toast notifications.
    pub fn clear_notifications(&mut self) {
        if !self.notifications.is_empty() {
            self.notifications.clear();
            self.damage.mark_dirty(self.surface.bounds());
        }
    }

    /// Returns the currently displayed toast notifications.
    pub fn notifications(&self) -> &[DesktopNotification] {
        &self.notifications
    }

    /// Returns the active desktop keyboard layout (`Keymap::Us` or `Keymap::Es`).
    pub const fn keymap(&self) -> Keymap {
        self.keymap
    }

    /// Switches the active desktop keyboard layout and clears any pending dead key.
    pub fn set_keymap(&mut self, keymap: Keymap) {
        self.keymap = keymap;
        self.dead_key = None;
    }

    /// Returns the current desktop clipboard UTF-8 text.
    pub fn clipboard(&self) -> &str {
        &self.clipboard
    }

    /// Replaces the desktop clipboard text (truncated cleanly to [`MAX_CLIPBOARD_BYTES`]).
    pub fn set_clipboard(&mut self, text: &str) {
        self.clipboard.clear();
        for ch in text.chars() {
            if self.clipboard.len() + ch.len_utf8() > MAX_CLIPBOARD_BYTES {
                break;
            }
            self.clipboard.push(ch);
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
            restore_bounds: None,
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

    /// Minimizes window `id` (hides it while keeping its taskbar pill for 1-click restore).
    pub fn minimize_window(&mut self, id: WindowId) -> Result<(), UiError> {
        let Some(pos) = self.windows.iter().position(|w| w.id == id) else {
            return Err(UiError::WindowNotFound);
        };
        let old_bounds = self.windows[pos].bounds;
        self.windows[pos].visible = false;
        self.windows[pos].active = false;
        self.mark_clamped_dirty(old_bounds);
        if let Some(next) = self.windows.iter_mut().rev().find(|w| w.visible) {
            next.active = true;
            let nb = next.bounds;
            self.mark_clamped_dirty(nb);
        }
        self.mark_clamped_dirty(self.status_bar_rect());
        Ok(())
    }

    /// Toggles maximized full-desktop workspace state for window `id`, returning new bounds.
    pub fn toggle_maximize_window(&mut self, id: WindowId) -> Result<Rect, UiError> {
        let Some(pos) = self.windows.iter().position(|w| w.id == id) else {
            return Err(UiError::WindowNotFound);
        };
        let old_bounds = self.windows[pos].bounds;
        let new_bounds = if let Some(saved) = self.windows[pos].restore_bounds.take() {
            saved
        } else {
            self.windows[pos].restore_bounds = Some(old_bounds);
            let work_h = self
                .surface
                .height()
                .saturating_sub(WindowChrome::STATUS_BAR_HEIGHT)
                .max(MIN_WINDOW_HEIGHT);
            Rect::new(0, 0, self.surface.width().max(MIN_WINDOW_WIDTH), work_h)
        };
        self.windows[pos].bounds = new_bounds;
        self.windows[pos].visible = true;
        self.mark_clamped_dirty(old_bounds);
        self.mark_clamped_dirty(new_bounds);
        self.mark_clamped_dirty(self.status_bar_rect());
        Ok(new_bounds)
    }

    /// Snaps window `id` to the left half, right half, full workspace, or restores pre-snap bounds.
    pub fn snap_window(&mut self, id: WindowId, snap: WindowSnap) -> Result<Rect, UiError> {
        let Some(pos) = self.windows.iter().position(|w| w.id == id) else {
            return Err(UiError::WindowNotFound);
        };
        let old_bounds = self.windows[pos].bounds;
        let desk_w = self.surface.width().max(MIN_WINDOW_WIDTH);
        let work_h = self
            .surface
            .height()
            .saturating_sub(WindowChrome::STATUS_BAR_HEIGHT)
            .max(MIN_WINDOW_HEIGHT);
        let half_w = (desk_w / 2).max(MIN_WINDOW_WIDTH);

        let new_bounds = match snap {
            WindowSnap::Left => {
                if self.windows[pos].restore_bounds.is_none() {
                    self.windows[pos].restore_bounds = Some(old_bounds);
                }
                Rect::new(0, 0, half_w, work_h)
            }
            WindowSnap::Right => {
                if self.windows[pos].restore_bounds.is_none() {
                    self.windows[pos].restore_bounds = Some(old_bounds);
                }
                let right_w = desk_w.saturating_sub(half_w).max(MIN_WINDOW_WIDTH);
                let right_x = desk_w.saturating_sub(right_w) as i32;
                Rect::new(right_x, 0, right_w, work_h)
            }
            WindowSnap::Maximize => {
                if self.windows[pos].restore_bounds.is_none() {
                    self.windows[pos].restore_bounds = Some(old_bounds);
                }
                Rect::new(0, 0, desk_w, work_h)
            }
            WindowSnap::Restore => {
                if let Some(saved) = self.windows[pos].restore_bounds.take() {
                    saved
                } else {
                    old_bounds
                }
            }
        };

        self.windows[pos].bounds = new_bounds;
        self.windows[pos].visible = true;
        self.mark_clamped_dirty(old_bounds);
        self.mark_clamped_dirty(new_bounds);
        self.mark_clamped_dirty(self.status_bar_rect());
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
            self.drag,
            Some(DragMode::Move { id: drag_id, .. } | DragMode::Resize { id: drag_id, .. })
                if drag_id == id
        ) {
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

    /// Resizes window `id` to `(w, h)`, clamping to minimum chrome bounds and keeping it
    /// inside the desktop area above the status bar, updating root node bounds and damage.
    pub fn resize_window(&mut self, id: WindowId, w: u32, h: u32) -> Result<Rect, UiError> {
        let pos = self
            .windows
            .iter()
            .position(|w| w.id == id)
            .ok_or(UiError::WindowNotFound)?;
        let old_bounds = self.windows[pos].bounds;
        let desktop_w = self.width();
        let usable_h = self
            .height()
            .saturating_sub(WindowChrome::STATUS_BAR_HEIGHT);
        let origin_x = old_bounds.x.max(0) as u32;
        let origin_y = old_bounds.y.max(0) as u32;

        let min_w = MIN_WINDOW_WIDTH.min(desktop_w);
        let max_w = desktop_w.saturating_sub(origin_x).clamp(min_w, desktop_w);
        let min_h = MIN_WINDOW_HEIGHT.min(usable_h);
        let max_h = usable_h.saturating_sub(origin_y).clamp(min_h, usable_h);

        let clamped_w = w.clamp(min_w, max_w);
        let clamped_h = h.clamp(min_h, max_h);

        let win = &mut self.windows[pos];
        win.bounds.w = clamped_w;
        win.bounds.h = clamped_h;
        let new_bounds = win.bounds;
        let new_client = WindowChrome::client_rect(new_bounds);
        let root_id = win.tree.root;
        if let Some(root_node) = win.tree.get_mut(root_id) {
            root_node.bounds = Rect::new(0, 0, new_client.w, new_client.h);
        }

        self.mark_clamped_dirty(old_bounds);
        self.mark_clamped_dirty(new_bounds);
        Ok(new_bounds)
    }

    /// Returns the taskbar launcher button rectangle for `id`, if visible in the status bar.
    pub fn launcher_button_rect(&self, id: &str) -> Option<Rect> {
        let bar = self.status_bar_rect();
        if bar.is_empty() || bar.h < 4 {
            return None;
        }
        let btn = LAUNCHER_BUTTONS.iter().find(|b| b.id == id)?;
        let rect = Rect::new(
            bar.x.saturating_add(btn.x),
            bar.y.saturating_add(2),
            btn.w,
            bar.h.saturating_sub(4),
        );
        (rect.right() <= bar.right()).then_some(rect)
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
            InputEvent::PointerScroll { delta } => {
                if delta != 0 {
                    let (px, py) = (self.pointer.x, self.pointer.y);
                    let target = self
                        .windows
                        .iter()
                        .rev()
                        .find(|w| w.visible && w.bounds.contains_point(px, py))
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
                    } else if WindowChrome::maximize_button_rect(win_bounds).contains_point(px, py)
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
                    } else if WindowChrome::minimize_button_rect(win_bounds).contains_point(px, py)
                    {
                        let _ = self.minimize_window(win_id);
                    } else if WindowChrome::resize_handle_rect(win_bounds).contains_point(px, py) {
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
                    } else if WindowChrome::title_bar_rect(win_bounds).contains_point(px, py) {
                        if self.activate_window(win_id).is_ok() {
                            self.drag = Some(DragMode::Move {
                                id: win_id,
                                off_x: px.saturating_sub(win_bounds.x),
                                off_y: py.saturating_sub(win_bounds.y),
                            });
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
                if let Some(DragMode::Resize { id, .. }) = self.drag.take()
                    && let Some(win) = self.window(id)
                {
                    let client = win.client_rect();
                    outcomes.push(DesktopOutcome::Action(ActionEvent {
                        window_id: id,
                        node_id: 0,
                        action: String::from("resize"),
                        arg: format!("{}x{}", client.w, client.h),
                    }));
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
                    .find(|w| w.visible && w.bounds.contains_point(px, py))
                    .map(|w| (w.id, w.bounds));
                if let Some((win_id, win_bounds)) = hit {
                    let was_active = self.active_window_id() == Some(win_id);
                    if self.activate_window(win_id).is_ok() && !was_active {
                        outcomes.push(DesktopOutcome::WindowActivated(win_id));
                    }
                    let client = WindowChrome::client_rect(win_bounds);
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
                            self.damage.mark_dirty(self.surface.bounds());
                        }
                        return outcomes;
                    }
                    KEY_RIGHTALT => {
                        self.modifiers.altgr = pressed;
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
                        self.damage.mark_dirty(self.surface.bounds());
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
                if self.modifiers.alt
                    && !self.modifiers.ctrl
                    && let Some(snap) = match kind {
                        KeyKind::Left => Some(WindowSnap::Left),
                        KeyKind::Right => Some(WindowSnap::Right),
                        KeyKind::Up => Some(WindowSnap::Maximize),
                        KeyKind::Down => Some(WindowSnap::Restore),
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
                                's' | 'S'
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
                            ) =>
                    {
                        let focused = self
                            .window(win_id)
                            .and_then(|w| w.tree.focused_node())
                            .unwrap_or(0);
                        let shortcut = match ch.to_ascii_lowercase() {
                            's' => "ctrl+s",
                            'f' => "ctrl+f",
                            'w' => "ctrl+w",
                            'r' => "ctrl+r",
                            't' => "ctrl+t",
                            'l' => "ctrl+l",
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
                    | KeyKind::Up
                    | KeyKind::Down
                    | KeyKind::Left
                    | KeyKind::Right
                    | KeyKind::PageUp
                    | KeyKind::PageDown
                    | KeyKind::PrintScreen => {
                        let label = match kind {
                            KeyKind::Escape => "Escape",
                            KeyKind::Up => "Up",
                            KeyKind::Down => "Down",
                            KeyKind::Left => "Left",
                            KeyKind::Right => "Right",
                            KeyKind::PageUp => "PageUp",
                            KeyKind::PageDown => "PageDown",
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

        self.surface.clear(self.theme.desktop_bg());
        for win in &self.windows {
            if win.visible {
                render_window_into(&mut self.surface, win, 0, 0);
            }
        }
        self.render_notifications();
        self.render_alt_tab_switcher();
        self.render_context_menu();
        self.render_tray_popup();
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
        if let Some(menu) = self.context_menu {
            self.mark_clamped_dirty(menu.rect);
        }
        if let Some(popup_rect) = self.active_tray_popup_rect() {
            self.mark_clamped_dirty(popup_rect);
        }

        match self.drag {
            Some(DragMode::Move { id, off_x, off_y }) => {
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
            None => {}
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
        let tray_reserve = if bar.w >= SYSTEM_TRAY_TOTAL_W + 420 {
            SYSTEM_TRAY_TOTAL_W as i32 + 4
        } else {
            0
        };
        let pill_limit_x = bar.right().saturating_sub(tray_reserve);
        let mut x = bar.x.saturating_add(TASKBAR_PILL_START_X);
        let mut pills = Vec::with_capacity(ids.len());
        for id in ids {
            let avail = pill_limit_x.saturating_sub(x).max(0) as u32;
            let pill_w = TASKBAR_PILL_WIDTH.min(avail);
            if pill_w < 36 {
                break;
            }
            pills.push((id, Rect::new(x, pill_y, pill_w, pill_h)));
            x = x
                .saturating_add_unsigned(pill_w)
                .saturating_add(TASKBAR_PILL_GAP);
        }
        pills
    }

    fn step_alt_tab(&mut self, reverse: bool) -> Option<WindowId> {
        let len = self.windows.len();
        if len == 0 {
            self.alt_tab = None;
            return None;
        }
        if len == 1 {
            let id = self.windows[0].id;
            let _ = self.activate_window(id);
            self.alt_tab = Some(AltTabState {
                order: vec![id],
                index: 0,
                original: Some(id),
            });
            self.damage.mark_dirty(self.surface.bounds());
            return Some(id);
        }
        if self.alt_tab.is_none() {
            let order: Vec<WindowId> = self.windows.iter().rev().map(|w| w.id).collect();
            let original = self.active_window_id();
            self.alt_tab = Some(AltTabState {
                order,
                index: 0,
                original,
            });
        }
        let target_id = {
            let sw = self.alt_tab.as_mut()?;
            // Prune any closed windows from the snapshot.
            sw.order
                .retain(|id| self.windows.iter().any(|w| w.id == *id));
            if sw.order.is_empty() {
                return None;
            }
            let n = sw.order.len();
            sw.index = if reverse {
                (sw.index + n - 1) % n
            } else {
                (sw.index + 1) % n
            };
            sw.order[sw.index]
        };
        let _ = self.activate_window(target_id);
        self.damage.mark_dirty(self.surface.bounds());
        Some(target_id)
    }

    fn render_alt_tab_switcher(&mut self) {
        let Some(sw) = self.alt_tab.as_ref() else {
            return;
        };
        if sw.order.is_empty() {
            return;
        }
        let visible_n = sw.order.len().min(8);
        let hud_w = 420u32.min(self.surface.width().saturating_sub(32));
        let row_h = 30u32;
        let hud_h = 38 + (visible_n as u32) * row_h + 10;
        let hx = (self.surface.width().saturating_sub(hud_w) / 2) as i32;
        let hy = (self
            .surface
            .height()
            .saturating_sub(WindowChrome::STATUS_BAR_HEIGHT)
            .saturating_sub(hud_h)
            / 2) as i32;
        let rect = Rect::new(hx, hy, hud_w, hud_h);
        let bg = self.theme.toast_bg();
        let fg = self.theme.toast_fg();
        let accent = Color::rgb(0x38, 0xBD, 0xF8);

        self.surface.fill_rect(rect, bg);
        self.surface
            .draw_rect_outline(rect, 2, Color::BORDER_ACTIVE);
        self.surface.fill_rect(
            Rect::new(hx + 2, hy + 2, hud_w.saturating_sub(4), 26),
            Color::TITLE_ACTIVE,
        );
        let _ = draw_text(
            &mut self.surface,
            hx + 12,
            hy + 7,
            Color::WHITE,
            "Switch Window (Alt+Tab)",
            Some(rect),
        );

        let selected_id = sw.order.get(sw.index).copied();
        for (idx, &wid) in sw.order.iter().take(visible_n).enumerate() {
            let title = self
                .windows
                .iter()
                .find(|w| w.id == wid)
                .map(|w| w.title.as_str())
                .unwrap_or("Window");
            let ry = hy + 34 + (idx as i32) * (row_h as i32);
            let row_rect = Rect::new(hx + 8, ry, hud_w.saturating_sub(16), row_h - 4);
            let is_sel = Some(wid) == selected_id;
            let row_bg = if is_sel {
                Color::BUTTON_BG
            } else {
                Color::TITLE_INACTIVE
            };
            self.surface.fill_rect(row_rect, row_bg);
            if is_sel {
                self.surface
                    .fill_rect(Rect::new(row_rect.x, row_rect.y, 4, row_rect.h), accent);
            }
            self.surface
                .draw_rect_outline(row_rect, 1, Color::BORDER_INACTIVE);
            let label = format!("{}  {}", idx + 1, title);
            let text_clip = Rect::new(
                row_rect.x + 10,
                row_rect.y,
                row_rect.w.saturating_sub(14),
                row_rect.h,
            );
            let _ = draw_text(
                &mut self.surface,
                row_rect.x + 10,
                row_rect.y + 5,
                if is_sel { Color::WHITE } else { fg },
                &label,
                Some(text_clip),
            );
        }
    }

    fn render_context_menu(&mut self) {
        let Some(menu) = self.context_menu else {
            return;
        };
        let bg = self.theme.toast_bg();
        let fg = self.theme.toast_fg();
        let accent = Color::rgb(0x38, 0xBD, 0xF8);
        self.surface.fill_rect(menu.rect, bg);
        self.surface
            .draw_rect_outline(menu.rect, 1, Color::BORDER_ACTIVE);
        for (idx, item) in DESKTOP_CONTEXT_ITEMS.iter().enumerate() {
            let ir = menu.item_rect(idx);
            let hovered = ir.contains_point(self.pointer.x, self.pointer.y);
            if hovered {
                self.surface.fill_rect(ir, Color::BUTTON_BG);
            }
            self.surface
                .fill_rect(Rect::new(ir.x + 3, ir.y + 7, 4, 12), accent);
            let _ = draw_text(
                &mut self.surface,
                ir.x + 12,
                ir.y + 5,
                if hovered { Color::WHITE } else { fg },
                item.label,
                Some(ir),
            );
        }
    }

    fn render_notifications(&mut self) {
        if self.notifications.is_empty() {
            return;
        }
        let card_w: u32 = 348.min(self.surface.width().saturating_sub(24));
        let card_h: u32 = 52;
        if card_w < 80 {
            return;
        }
        let x = (self.surface.width() - card_w - 12) as i32;
        let bg = self.theme.toast_bg();
        let fg = self.theme.toast_fg();
        let accent = Color::rgb(0x38, 0xBD, 0xF8);
        let border = Color::BORDER_ACTIVE;
        for (idx, notif) in self.notifications.iter().enumerate() {
            let y = 12 + (idx as i32) * (card_h as i32 + 8);
            let rect = Rect::new(x, y, card_w, card_h);
            let text_clip = Rect::new(x + 12, y, card_w.saturating_sub(22), card_h);
            self.surface.fill_rect(rect, bg);
            self.surface.fill_rect(Rect::new(x, y, 4, card_h), accent);
            self.surface.draw_rect_outline(rect, 1, border);
            let _ = draw_text(
                &mut self.surface,
                x + 12,
                y + 8,
                accent,
                &notif.title,
                Some(text_clip),
            );
            let _ = draw_text(
                &mut self.surface,
                x + 12,
                y + 28,
                fg,
                &notif.body,
                Some(text_clip),
            );
        }
    }

    fn render_status_bar(&mut self) {
        let bar = self.status_bar_rect();
        if bar.is_empty() {
            return;
        }
        self.surface.fill_rect(bar, self.theme.status_bg());
        self.surface
            .fill_rect(Rect::new(bar.x, bar.y, bar.w, 1), Color::BORDER_INACTIVE);

        // Render clickable launcher buttons on the left of the status bar with distinct vector accent bars.
        for btn in LAUNCHER_BUTTONS {
            let Some(btn_rect) = self.launcher_button_rect(btn.id) else {
                continue;
            };
            let accent = match btn.id {
                "terminal" => Color::rgb(0x22, 0xC5, 0x5E),
                "browser" => Color::rgb(0x38, 0xBD, 0xF8),
                "files" => Color::rgb(0xF5, 0x9E, 0x0B),
                "notes" => Color::rgb(0xA8, 0x55, 0xF7),
                "guard" => Color::rgb(0xEF, 0x44, 0x44),
                "ai" => Color::rgb(0x06, 0xB6, 0xD4),
                "store" => Color::rgb(0x14, 0xB8, 0xA6),
                _ => Color::rgb(0x63, 0x66, 0xF1),
            };
            self.surface.fill_rect(btn_rect, Color::BUTTON_BG);
            self.surface.fill_rect(
                Rect::new(
                    btn_rect.x + 3,
                    btn_rect.bottom().saturating_sub(3),
                    btn_rect.w.saturating_sub(6),
                    2,
                ),
                accent,
            );
            self.surface
                .draw_rect_outline(btn_rect, 1, Color::BORDER_ACTIVE);
            // Soften outer corner pixels for a distinct rounded-pill look.
            self.surface
                .set_pixel(btn_rect.x, btn_rect.y, Color::STATUS_BG);
            self.surface
                .set_pixel(btn_rect.right() - 1, btn_rect.y, Color::STATUS_BG);
            self.surface
                .set_pixel(btn_rect.x, btn_rect.bottom() - 1, Color::STATUS_BG);
            self.surface.set_pixel(
                btn_rect.right() - 1,
                btn_rect.bottom() - 1,
                Color::STATUS_BG,
            );
            let (label_w, _) = measure_text(btn.label);
            let tx = btn_rect
                .x
                .saturating_add_unsigned(btn_rect.w.saturating_sub(label_w) / 2);
            let ty = btn_rect
                .y
                .saturating_add_unsigned(btn_rect.h.saturating_sub(GLYPH_HEIGHT) / 2);
            let _ = draw_text(
                &mut self.surface,
                tx,
                ty,
                Color::WHITE,
                btn.label,
                Some(btn_rect),
            );
        }

        // Subtle divider separating launcher buttons from open window switcher pills.
        let sep_x = bar.x.saturating_add(TASKBAR_PILL_START_X - 4);
        if sep_x < bar.right() && bar.h >= 8 {
            self.surface.fill_rect(
                Rect::new(sep_x, bar.y.saturating_add(4), 1, bar.h.saturating_sub(8)),
                Color::BORDER_INACTIVE,
            );
        }

        let mut last_pill_right = bar.x.saturating_add(TASKBAR_PILL_START_X);
        let pills = self.taskbar_pills();
        for (win_id, pill_rect) in pills {
            let Some(win) = self.windows.iter().find(|w| w.id == win_id) else {
                continue;
            };
            last_pill_right = pill_rect.right();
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

        let mut tray_left = bar.right();
        for btn in SYSTEM_TRAY_BUTTONS {
            let Some(btn_rect) = self.tray_button_rect(btn.id) else {
                continue;
            };
            tray_left = tray_left.min(btn_rect.x);
            self.surface.fill_rect(btn_rect, btn.bg);
            self.surface
                .draw_rect_outline(btn_rect, 1, Color::BORDER_ACTIVE);
            let (label_w, _) = measure_text(btn.label);
            let tx = btn_rect
                .x
                .saturating_add_unsigned(btn_rect.w.saturating_sub(label_w) / 2);
            let ty = btn_rect
                .y
                .saturating_add_unsigned(btn_rect.h.saturating_sub(GLYPH_HEIGHT) / 2);
            let _ = draw_text(
                &mut self.surface,
                tx,
                ty,
                Color::WHITE,
                btn.label,
                Some(btn_rect),
            );
        }

        let status_label = if !self.status_text.is_empty() {
            self.status_text.as_str()
        } else if self.windows.is_empty() {
            "RusticOS | Ready"
        } else {
            "RusticOS"
        };
        let (prefix_label, clock_token) = split_status_clock(status_label);
        let mut status_right_bound = tray_left;
        if let Some(clock_rect) = self.clock_rect()
            && clock_rect.x >= last_pill_right.saturating_add(8)
        {
            let clock_bg = if self.tray_popup == Some(TrayPopup::Calendar) {
                Color::TITLE_ACTIVE
            } else {
                Color::rgb(0x27, 0x35, 0x4A)
            };
            self.surface.fill_rect(clock_rect, clock_bg);
            self.surface
                .draw_rect_outline(clock_rect, 1, Color::BORDER_ACTIVE);
            let clk_str = clock_token.unwrap_or("--:--");
            let (cw, _) = measure_text(clk_str);
            let cx = clock_rect
                .x
                .saturating_add_unsigned(clock_rect.w.saturating_sub(cw) / 2);
            let cy = clock_rect
                .y
                .saturating_add_unsigned(clock_rect.h.saturating_sub(GLYPH_HEIGHT) / 2);
            let _ = draw_text(
                &mut self.surface,
                cx,
                cy,
                Color::WHITE,
                clk_str,
                Some(clock_rect),
            );
            status_right_bound = clock_rect.x;
        }
        let (status_w, _) = measure_text(prefix_label);
        let status_x = status_right_bound.saturating_sub(status_w as i32 + 10);
        if !prefix_label.is_empty() && status_x >= last_pill_right.saturating_add(8) {
            let text_y = bar
                .y
                .saturating_add_unsigned(bar.h.saturating_sub(GLYPH_HEIGHT) / 2);
            let _ = draw_text(
                &mut self.surface,
                status_x,
                text_y,
                self.theme.status_fg(),
                prefix_label,
                Some(bar),
            );
        }
    }

    fn render_tray_popup(&mut self) {
        let Some(popup) = self.tray_popup else {
            return;
        };
        match popup {
            TrayPopup::Volume => self.render_volume_popup(),
            TrayPopup::Calendar => self.render_calendar_popup(),
        }
    }

    fn render_volume_popup(&mut self) {
        let Some(rect) = self.volume_popup_rect() else {
            return;
        };
        let bg = self.theme.toast_bg();
        let fg = self.theme.toast_fg();
        self.surface.fill_rect(rect, bg);
        self.surface
            .draw_rect_outline(rect, 2, Color::BORDER_ACTIVE);
        self.surface.fill_rect(
            Rect::new(rect.x + 2, rect.y + 2, rect.w.saturating_sub(4), 26),
            Color::TITLE_ACTIVE,
        );
        let _ = draw_text(
            &mut self.surface,
            rect.x + 10,
            rect.y + 7,
            Color::WHITE,
            "Audio Volume",
            Some(rect),
        );
        let pct_str = if self.volume_pct == 0 {
            String::from("MUTED")
        } else {
            format!("{}%", self.volume_pct)
        };
        let (pw, _) = measure_text(&pct_str);
        let _ = draw_text(
            &mut self.surface,
            rect.right() - pw as i32 - 10,
            rect.y + 7,
            if self.volume_pct == 0 {
                Color::rgb(0xFB, 0x71, 0x85)
            } else {
                Color::rgb(0x4A, 0xDE, 0x80)
            },
            &pct_str,
            Some(rect),
        );

        let track = Rect::new(rect.x + 12, rect.y + 40, rect.w.saturating_sub(24), 18);
        self.surface.fill_rect(track, Color::rgb(0x0F, 0x17, 0x2A));
        self.surface
            .draw_rect_outline(track, 1, Color::BORDER_INACTIVE);
        let fill_w = ((track.w.saturating_sub(2)) * u32::from(self.volume_pct)) / 100;
        if fill_w > 0 {
            let fill_color = if self.volume_pct >= 70 {
                Color::rgb(0x22, 0xC5, 0x5E)
            } else {
                Color::rgb(0x38, 0xBD, 0xF8)
            };
            self.surface.fill_rect(
                Rect::new(track.x + 1, track.y + 1, fill_w, track.h - 2),
                fill_color,
            );
        }

        let mute_lbl = if self.volume_pct == 0 {
            "Unmute"
        } else {
            "Mute"
        };
        for (id, label, base_bg) in [
            ("vol_down", "-10", Color::BUTTON_BG),
            (
                "vol_mute",
                mute_lbl,
                if self.volume_pct == 0 {
                    Color::rgb(0xB8, 0x3B, 0x4A)
                } else {
                    Color::rgb(0x33, 0x41, 0x55)
                },
            ),
            ("vol_up", "+10", Color::rgb(0x25, 0x63, 0xEB)),
        ] {
            if let Some(br) = self.volume_popup_button_rect(id) {
                let hovered = br.contains_point(self.pointer.x, self.pointer.y);
                let fill = if hovered {
                    Color::TITLE_ACTIVE
                } else {
                    base_bg
                };
                self.surface.fill_rect(br, fill);
                self.surface.draw_rect_outline(br, 1, Color::BORDER_ACTIVE);
                let (lw, _) = measure_text(label);
                let tx = br.x + ((br.w.saturating_sub(lw)) / 2) as i32;
                let ty = br.y + ((br.h.saturating_sub(GLYPH_HEIGHT)) / 2) as i32;
                let _ = draw_text(&mut self.surface, tx, ty, Color::WHITE, label, Some(br));
            }
        }
        let _ = fg;
    }

    fn render_calendar_popup(&mut self) {
        let Some(rect) = self.calendar_popup_rect() else {
            return;
        };
        let bg = self.theme.toast_bg();
        let fg = self.theme.toast_fg();
        self.surface.fill_rect(rect, bg);
        self.surface
            .draw_rect_outline(rect, 2, Color::BORDER_ACTIVE);
        self.surface.fill_rect(
            Rect::new(rect.x + 2, rect.y + 2, rect.w.saturating_sub(4), 28),
            Color::TITLE_ACTIVE,
        );
        let header = format!("{} {}", month_name(self.cal_month), self.cal_year);
        let (hw, _) = measure_text(&header);
        let _ = draw_text(
            &mut self.surface,
            rect.x + ((rect.w.saturating_sub(hw)) / 2) as i32,
            rect.y + 8,
            Color::WHITE,
            &header,
            Some(rect),
        );

        let col_w = 30i32;
        let grid_x = rect.x + 13;
        let dow_y = rect.y + 36;
        for (idx, lbl) in ["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"]
            .iter()
            .enumerate()
        {
            let color = if idx >= 5 {
                Color::rgb(0xFB, 0x92, 0x3C)
            } else {
                Color::rgb(0x38, 0xBD, 0xF8)
            };
            let _ = draw_text(
                &mut self.surface,
                grid_x + (idx as i32) * col_w + 5,
                dow_y,
                color,
                lbl,
                Some(rect),
            );
        }
        self.surface.fill_rect(
            Rect::new(rect.x + 8, rect.y + 54, rect.w.saturating_sub(16), 1),
            Color::BORDER_INACTIVE,
        );

        let first_dow = weekday_mon0(self.cal_year, self.cal_month, 1) as i32;
        let total_days = days_in_month(self.cal_year, self.cal_month);
        let grid_y = rect.y + 58;
        let row_h = 22i32;
        for d in 1..=total_days {
            let slot = first_dow + i32::from(d - 1);
            let row = slot / 7;
            let col = slot % 7;
            let cell = Rect::new(grid_x + col * col_w, grid_y + row * row_h, 26, 19);
            let is_today = d == self.cal_day;
            if is_today {
                self.surface.fill_rect(cell, Color::rgb(0x25, 0x63, 0xEB));
                self.surface
                    .draw_rect_outline(cell, 1, Color::rgb(0x38, 0xBD, 0xF8));
            }
            let day_str = format!("{d:2}");
            let _ = draw_text(
                &mut self.surface,
                cell.x + 5,
                cell.y + 2,
                if is_today { Color::WHITE } else { fg },
                &day_str,
                Some(cell),
            );
        }

        let footer_y = rect.bottom() - 24;
        self.surface.fill_rect(
            Rect::new(rect.x + 8, footer_y - 4, rect.w.saturating_sub(16), 1),
            Color::BORDER_INACTIVE,
        );
        let (_, clock_token) = split_status_clock(&self.status_text);
        let clk = clock_token.unwrap_or("--:--");
        let footer = format!(
            "{:04}-{:02}-{:02} | {}",
            self.cal_year, self.cal_month, self.cal_day, clk
        );
        let (fw, _) = measure_text(&footer);
        let _ = draw_text(
            &mut self.surface,
            rect.x + ((rect.w.saturating_sub(fw)) / 2) as i32,
            footer_y,
            Color::rgb(0x94, 0xA3, 0xB8),
            &footer,
            Some(rect),
        );
    }
}

fn split_status_clock(status: &str) -> (&str, Option<&str>) {
    if let Some((prefix, tail)) = status.rsplit_once(" | ")
        && tail.len() == 5
        && tail.as_bytes()[2] == b':'
    {
        return (prefix, Some(tail));
    }
    (status, None)
}

const fn is_leap_year(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

const fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

const fn month_name(month: u8) -> &'static str {
    match month {
        1 => "January",
        2 => "February",
        3 => "March",
        4 => "April",
        5 => "May",
        6 => "June",
        7 => "July",
        8 => "August",
        9 => "September",
        10 => "October",
        11 => "November",
        12 => "December",
        _ => "Month",
    }
}

/// Tomohiko Sakamoto's algorithm returning weekday as `0 = Monday .. 6 = Sunday`.
const fn weekday_mon0(year: u16, month: u8, day: u8) -> u8 {
    const T: [u16; 12] = [0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4];
    let m = if month < 1 || month > 12 {
        1
    } else {
        month as usize
    };
    let y = if m < 3 { year.saturating_sub(1) } else { year };
    let sun0 = (y + y / 4 - y / 100 + y / 400 + T[m - 1] + day as u16) % 7;
    ((sun0 + 6) % 7) as u8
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
        let max_rect = WindowChrome::maximize_button_rect(win_rect);
        let min_rect = WindowChrome::minimize_button_rect(win_rect);
        let right_bound = if !min_rect.is_empty() {
            min_rect.x
        } else if !max_rect.is_empty() {
            max_rect.x
        } else if !close_rect.is_empty() {
            close_rect.x
        } else {
            title_rect.right()
        };
        let title_clip_w = if right_bound > title_rect.x {
            (right_bound - title_rect.x) as u32
        } else {
            0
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
        let chrome_btn_bg = Color::rgb(64, 78, 96);
        if !min_rect.is_empty() {
            target.fill_rect(min_rect, chrome_btn_bg);
            let gx = min_rect
                .x
                .saturating_add_unsigned(min_rect.w.saturating_sub(GLYPH_WIDTH) / 2);
            let gy = min_rect
                .y
                .saturating_add_unsigned(min_rect.h.saturating_sub(GLYPH_HEIGHT) / 2);
            let _ = draw_text(target, gx, gy, Color::WHITE, "_", Some(min_rect));
        }
        if !max_rect.is_empty() {
            target.fill_rect(max_rect, chrome_btn_bg);
            let gx = max_rect
                .x
                .saturating_add_unsigned(max_rect.w.saturating_sub(GLYPH_WIDTH) / 2);
            let gy = max_rect
                .y
                .saturating_add_unsigned(max_rect.h.saturating_sub(GLYPH_HEIGHT) / 2);
            let sym = if win.restore_bounds.is_some() {
                "-"
            } else {
                "+"
            };
            let _ = draw_text(target, gx, gy, Color::WHITE, sym, Some(max_rect));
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
    } else {
        // Native semantic-first widget rendering directly from the window's SemanticTree.
        for id in win.tree.ordered_ids() {
            let Some(node) = win.tree.get(id) else {
                continue;
            };
            render_semantic_node(target, node, client_rect);
        }
    }

    draw_resize_grip(target, win_rect, border_color);
}

fn draw_resize_grip(target: &mut Surface, win_rect: Rect, color: Color) {
    let grip = WindowChrome::resize_handle_rect(win_rect);
    if grip.w < 12 || grip.h < 12 {
        return;
    }
    let rx = win_rect.right().saturating_sub(3);
    let ry = win_rect.bottom().saturating_sub(3);
    for span in [9i32, 6, 3] {
        for i in 0..span {
            let px = rx.saturating_sub(span - 1).saturating_add(i);
            let py = ry.saturating_sub(i);
            if grip.contains_point(px, py) {
                target.set_pixel(px, py, color);
            }
        }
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
