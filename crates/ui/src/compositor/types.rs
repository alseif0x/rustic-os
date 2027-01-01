// SPDX-License-Identifier: Apache-2.0
//! Public data types, window chrome geometry, and layout constants for the RusticOS compositor.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::color::Color;
use crate::icons::{CursorShape, IconId};
use crate::semantic::{NodeId, SemanticTree, WindowId};
use crate::surface::{Rect, Surface};

use super::shell_theme::{WindowControlsSide, dp};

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

/// Number of virtual desktops (workspaces `0..WORKSPACE_COUNT`) managed by [`Desktop`].
pub const WORKSPACE_COUNT: u8 = 4;

/// Live ACPI AC/battery and thermal status rendered in the desktop taskbar power pill.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowerStatus {
    pub ac_online: bool,
    pub battery_present: bool,
    pub battery_pct: u8,
    pub temp_deci_c: u16,
}

impl PowerStatus {
    /// Packs power telemetry into a single `u64` IPC control word (bit 31 = valid flag).
    pub const fn pack_u64(self) -> u64 {
        let mut word = 0x8000_0000u64;
        if self.ac_online {
            word |= 0x4000_0000;
        }
        if self.battery_present {
            word |= 0x2000_0000;
        }
        let pct = if self.battery_pct > 100 {
            100
        } else {
            self.battery_pct
        };
        let temp = if self.temp_deci_c > 2000 {
            2000
        } else {
            self.temp_deci_c
        };
        word | ((pct as u64) << 16) | (temp as u64)
    }

    /// Unpacks a `u64` IPC control word into [`PowerStatus`] when bit 31 is set.
    pub const fn unpack_u64(word: u64) -> Option<Self> {
        if (word & 0x8000_0000) == 0 {
            return None;
        }
        let ac_online = (word & 0x4000_0000) != 0;
        let battery_present = (word & 0x2000_0000) != 0;
        let raw_pct = ((word >> 16) & 0xFF) as u8;
        let battery_pct = if raw_pct > 100 { 100 } else { raw_pct };
        let raw_temp = (word & 0xFFFF) as u16;
        let temp_deci_c = if raw_temp > 2000 { 2000 } else { raw_temp };
        Some(Self {
            ac_online,
            battery_present,
            battery_pct,
            temp_deci_c,
        })
    }
}

/// Maximum simultaneous windows managed by a [`Desktop`].
pub const MAX_WINDOWS: usize = 16;

/// Window style/placement bitflag: omit window title bar and border chrome.
pub const WIN_FLAG_FRAMELESS: u8 = 1 << 0;
/// Window style/placement bitflag: occupy the full desktop `(0, 0, width, height)`.
pub const WIN_FLAG_FULLSCREEN: u8 = 1 << 1;
/// Window style/placement bitflag: floating desktop overlay (Spotlight, drawers, HUDs).
pub const WIN_FLAG_OVERLAY: u8 = 1 << 2;
/// Window style/placement bitflag: automatically center `(x, y)` on the desktop at open time.
pub const WIN_FLAG_CENTERED: u8 = 1 << 3;
/// Window style/placement bitflag: keep pinned above standard windows in z-order.
pub const WIN_FLAG_ALWAYS_ON_TOP: u8 = 1 << 4;
/// Window style/placement bitflag: Client-Side Decorated (CSD) unified headerbar window.
///
/// Exposes a full-height interior (`1px` inset border when floating, full bounds when maximized)
/// while the compositor overlays Forge Capsules, rounded frame corners, dual drop shadow,
/// hairline rim, and a top `46dp` empty-area drag/double-click/menu band.
pub const WIN_FLAG_UNIFIED_HEADER: u8 = 1 << 5;

/// Typed bitmask wrapper around `WIN_FLAG_*` window style and placement flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WindowFlags(pub u8);

impl WindowFlags {
    pub const NONE: Self = Self(0);
    pub const FRAMELESS: Self = Self(WIN_FLAG_FRAMELESS);
    pub const FULLSCREEN: Self = Self(WIN_FLAG_FULLSCREEN);
    pub const OVERLAY: Self = Self(WIN_FLAG_OVERLAY);
    pub const CENTERED: Self = Self(WIN_FLAG_CENTERED);
    pub const ALWAYS_ON_TOP: Self = Self(WIN_FLAG_ALWAYS_ON_TOP);
    pub const UNIFIED_HEADER: Self = Self(WIN_FLAG_UNIFIED_HEADER);

    /// Wraps raw `WIN_FLAG_*` bits into a [`WindowFlags`] value.
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    /// Returns the underlying `WIN_FLAG_*` bitmask.
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns `true` if every bit in `mask` is set.
    pub const fn contains(self, mask: u8) -> bool {
        (self.0 & mask) == mask
    }

    pub const fn is_frameless(self) -> bool {
        (self.0 & WIN_FLAG_FRAMELESS) != 0
    }

    pub const fn is_fullscreen(self) -> bool {
        (self.0 & WIN_FLAG_FULLSCREEN) != 0
    }

    pub const fn is_overlay(self) -> bool {
        (self.0 & WIN_FLAG_OVERLAY) != 0
    }

    pub const fn is_centered(self) -> bool {
        (self.0 & WIN_FLAG_CENTERED) != 0
    }

    pub const fn is_always_on_top(self) -> bool {
        (self.0 & WIN_FLAG_ALWAYS_ON_TOP) != 0
    }

    pub const fn is_unified_header(self) -> bool {
        (self.0 & WIN_FLAG_UNIFIED_HEADER) != 0
    }
}

impl From<u8> for WindowFlags {
    fn from(bits: u8) -> Self {
        Self(bits)
    }
}

impl From<WindowFlags> for u8 {
    fn from(flags: WindowFlags) -> Self {
        flags.0
    }
}

/// Errors returned by [`Desktop`] compositor and semantic action operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UiError {
    WindowNotFound,
    NodeNotFound,
    UnsupportedAction,
    OutOfBounds,
    Unauthorized,
    Denied,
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
            Self::Denied => "operation denied while trusted system prompt is active",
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
    /// Height in pixels of each window's title bar (`34dp` at 100% scale).
    pub const TITLE_BAR_HEIGHT: u32 = Self::V5_TITLE_BAR_HEIGHT;
    /// Legacy constant retained for backwards compatibility (`24px`).
    pub const STATUS_BAR_HEIGHT: u32 = 24;
    /// Width in pixels of each window's outer border (`1px` Aurora Forge v5 hairline).
    pub const BORDER_WIDTH: u32 = 1;
    /// Active close button fill color (`#D9534F`).
    pub const CLOSE_BUTTON_ACTIVE: Color = Color::rgb(0xD9, 0x53, 0x4F);
    /// Inactive close button fill color (muted gray).
    pub const CLOSE_BUTTON_INACTIVE: Color = Color::rgb(0x52, 0x5F, 0x6E);

    /// Computes the title bar rectangle inside `window_bounds` (Aurora Forge v5 `34dp`).
    pub const fn title_bar_rect(window_bounds: Rect) -> Rect {
        Self::v5_title_bar_rect(window_bounds, 100)
    }

    /// Computes the close Forge Capsule rectangle inside the window's title bar (`Right`, 100%).
    pub const fn close_button_rect(window_bounds: Rect) -> Rect {
        Self::v5_button_rects(window_bounds, WindowControlsSide::Right, 100)[2].1
    }

    /// Computes the maximize/restore Forge Capsule rectangle inside the window's title bar (`Right`, 100%).
    pub const fn maximize_button_rect(window_bounds: Rect) -> Rect {
        Self::v5_button_rects(window_bounds, WindowControlsSide::Right, 100)[1].1
    }

    /// Computes the minimize Forge Capsule rectangle inside the window's title bar (`Right`, 100%).
    pub const fn minimize_button_rect(window_bounds: Rect) -> Rect {
        Self::v5_button_rects(window_bounds, WindowControlsSide::Right, 100)[0].1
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

    /// Computes the client content rectangle below the `34dp` title bar and inside the `1px` border.
    pub const fn client_rect(window_bounds: Rect) -> Rect {
        Self::v5_client_rect(window_bounds, 100)
    }

    /// Aurora Forge v5 logical title bar (`34dp`), floating radius (`12dp`), inner resize band
    /// (`4dp`), and outer invisible resize grab apron (`3dp`).
    pub const V5_TITLE_BAR_HEIGHT: u32 = 34;
    pub const V5_CORNER_RADIUS: u32 = 12;
    pub const V5_RESIZE_EDGE_PX: i32 = 4;
    pub const V5_RESIZE_OUTER_PX: i32 = 3;
    pub const V5_OVERLAY_CORNER_RADIUS: u32 = 14;
    pub const V5_CAPSULE_WIDTH: u32 = 26;
    pub const V5_CAPSULE_HEIGHT: u32 = 22;
    pub const V5_CAPSULE_RADIUS: u32 = 6;
    pub const V5_CAPSULE_GAP: u32 = 4;
    pub const V5_CAPSULE_PAD: u32 = 8;

    /// Computes the Aurora Forge v5 `34dp` title bar strip rectangle inside `bounds`.
    pub const fn v5_title_bar_rect(bounds: Rect, scale_pct: u32) -> Rect {
        let h = dp(Self::V5_TITLE_BAR_HEIGHT, scale_pct);
        Rect::new(
            bounds.x,
            bounds.y,
            bounds.w,
            if bounds.h < h { bounds.h } else { h },
        )
    }

    /// Computes the 3 Proposal A (`Forge Capsules`, `26x22dp`, `4dp` gap, `8dp` outer pad) button
    /// rectangles vertically centered inside [`Self::v5_title_bar_rect`]:
    /// `Right` -> `[Minimize, Maximize, Close]`; `Left` -> `[Close, Minimize, Maximize]`.
    pub const fn v5_button_rects(
        bounds: Rect,
        side: WindowControlsSide,
        scale_pct: u32,
    ) -> [(ChromeButton, Rect); 3] {
        let bar = Self::v5_title_bar_rect(bounds, scale_pct);
        let bw = dp(Self::V5_CAPSULE_WIDTH, scale_pct);
        let raw_h = dp(Self::V5_CAPSULE_HEIGHT, scale_pct);
        let bh = if bar.h < raw_h { bar.h } else { raw_h };
        let step = bw.saturating_add(dp(Self::V5_CAPSULE_GAP, scale_pct));
        let pad = dp(Self::V5_CAPSULE_PAD, scale_pct);
        let y = bar.y.saturating_add_unsigned(bar.h.saturating_sub(bh) / 2);
        match side {
            WindowControlsSide::Right => {
                let cx = bar.right().saturating_sub(pad.saturating_add(bw) as i32);
                let mx = cx.saturating_sub(step as i32);
                let nx = mx.saturating_sub(step as i32);
                [
                    (ChromeButton::Minimize, fit_capsule(bar, nx, y, bw, bh)),
                    (ChromeButton::Maximize, fit_capsule(bar, mx, y, bw, bh)),
                    (ChromeButton::Close, fit_capsule(bar, cx, y, bw, bh)),
                ]
            }
            WindowControlsSide::Left => {
                let cx = bar.x.saturating_add_unsigned(pad);
                let nx = cx.saturating_add_unsigned(step);
                let mx = nx.saturating_add_unsigned(step);
                [
                    (ChromeButton::Close, fit_capsule(bar, cx, y, bw, bh)),
                    (ChromeButton::Minimize, fit_capsule(bar, nx, y, bw, bh)),
                    (ChromeButton::Maximize, fit_capsule(bar, mx, y, bw, bh)),
                ]
            }
        }
    }

    /// Hit-tests `(px, py)` against the 3 Proposal A Forge Capsules for `side` and `scale_pct`.
    pub const fn v5_hit_button(
        bounds: Rect,
        px: i32,
        py: i32,
        side: WindowControlsSide,
        scale_pct: u32,
    ) -> Option<ChromeButton> {
        let btns = Self::v5_button_rects(bounds, side, scale_pct);
        let mut i = 0;
        while i < 3 {
            if btns[i].1.contains_point(px, py) {
                return Some(btns[i].0);
            }
            i += 1;
        }
        None
    }

    /// Hit-tests `(px, py)` against all 4 perimeter edges (`4dp` inward) and 4 diagonal corners
    /// (prioritized within `8dp` along the perimeter band).
    pub const fn v5_hit_resize_edge(
        bounds: Rect,
        px: i32,
        py: i32,
        scale_pct: u32,
    ) -> Option<ResizeEdge> {
        if !bounds.contains_point(px, py) {
            return None;
        }
        let max_band = (if bounds.w < bounds.h {
            bounds.w
        } else {
            bounds.h
        } / 2) as i32;
        if max_band <= 0 {
            return None;
        }
        let re = dp(Self::V5_RESIZE_EDGE_PX as u32, scale_pct) as i32;
        let rc = dp((Self::V5_RESIZE_EDGE_PX as u32) * 2, scale_pct) as i32;
        let edge = if re < max_band { re } else { max_band };
        let corner = if rc < max_band { rc } else { max_band };
        let (dl, dr) = (px - bounds.x, bounds.right() - 1 - px);
        let (dt, db) = (py - bounds.y, bounds.bottom() - 1 - py);
        let (nw, ne, nn, ns) = (dl < edge, dr < edge, dt < edge, db < edge);
        if !(nw || ne || nn || ns) {
            return None;
        }
        match (dt < corner, db < corner, dl < corner, dr < corner) {
            (true, _, true, _) => Some(ResizeEdge::NorthWest),
            (true, _, _, true) => Some(ResizeEdge::NorthEast),
            (_, true, true, _) => Some(ResizeEdge::SouthWest),
            (_, true, _, true) => Some(ResizeEdge::SouthEast),
            _ if nn => Some(ResizeEdge::North),
            _ if ns => Some(ResizeEdge::South),
            _ if nw => Some(ResizeEdge::West),
            _ => Some(ResizeEdge::East),
        }
    }

    /// Hit-tests `(px, py)` against the perimeter resize band extending `V5_RESIZE_OUTER_PX`
    /// (`3dp`) outside `bounds` and `V5_RESIZE_EDGE_PX` (`4dp`) inside `bounds`.
    pub const fn v5_hit_resize_edge_with_outer(
        bounds: Rect,
        px: i32,
        py: i32,
        scale_pct: u32,
    ) -> Option<ResizeEdge> {
        if bounds.contains_point(px, py) {
            return Self::v5_hit_resize_edge(bounds, px, py, scale_pct);
        }
        let outer = dp(Self::V5_RESIZE_OUTER_PX as u32, scale_pct) as i32;
        if px < bounds.x.saturating_sub(outer)
            || px >= bounds.right().saturating_add(outer)
            || py < bounds.y.saturating_sub(outer)
            || py >= bounds.bottom().saturating_add(outer)
        {
            return None;
        }
        let max_band = (if bounds.w < bounds.h {
            bounds.w
        } else {
            bounds.h
        } / 2) as i32;
        if max_band <= 0 {
            return None;
        }
        let rc = dp((Self::V5_RESIZE_EDGE_PX as u32) * 2, scale_pct) as i32;
        let corner = if rc < max_band { rc } else { max_band };
        let (dl, dr) = (px - bounds.x, bounds.right() - 1 - px);
        let (dt, db) = (py - bounds.y, bounds.bottom() - 1 - py);
        let (nw, ne, nn, ns) = (dl < 0, dr < 0, dt < 0, db < 0);
        match (dt < corner, db < corner, dl < corner, dr < corner) {
            (true, _, true, _) => Some(ResizeEdge::NorthWest),
            (true, _, _, true) => Some(ResizeEdge::NorthEast),
            (_, true, true, _) => Some(ResizeEdge::SouthWest),
            (_, true, _, true) => Some(ResizeEdge::SouthEast),
            _ if nn => Some(ResizeEdge::North),
            _ if ns => Some(ResizeEdge::South),
            _ if nw => Some(ResizeEdge::West),
            _ if ne => Some(ResizeEdge::East),
            _ => None,
        }
    }

    /// Maps a RusticOS window title to its matching Aurora Forge SDF [`IconId`].
    pub fn app_icon_for_title(title: &str) -> IconId {
        const TABLE: &[(&[&str], IconId)] = &[
            (&["terminal", "shell", "console"], IconId::Terminal),
            (&["firefox", "mozilla", "browser", "web"], IconId::Browser),
            (&["files", "file manager"], IconId::Files),
            (&["store", "package"], IconId::Store),
            (&["settings", "preferences"], IconId::Settings),
            (
                &["agent", "guard", "approval", "security"],
                IconId::ShieldCheck,
            ),
            (&["copilot", "assistant", "ai "], IconId::Copilot),
            (&["editor", "notes", "code"], IconId::Editor),
            (&["sysmon", "system monitor", "monitor"], IconId::SysMon),
            (&["hwdiag", "hardware", "diag"], IconId::HwDiag),
            (&["inspector", "rbus"], IconId::Inspector),
            (&["viewer", "image", "3d"], IconId::Viewer),
            (&["installer", "install"], IconId::Installer),
            (&["login", "greeter"], IconId::Login),
            (&["spotlight", "launcher"], IconId::Search),
            (&["ssh"], IconId::Ssh),
        ];
        if title.eq_ignore_ascii_case("ai") {
            return IconId::Copilot;
        }
        for &(keys, icon) in TABLE {
            if keys.iter().any(|k| contains_ascii_ci(title, k)) {
                return icon;
            }
        }
        IconId::HexLogo
    }
}

const fn fit_capsule(bar: Rect, x: i32, y: i32, w: u32, h: u32) -> Rect {
    if w == 0 || h == 0 || x < bar.x || (x as i64) + (w as i64) > (bar.x as i64) + (bar.w as i64) {
        Rect::new(0, 0, 0, 0)
    } else {
        Rect::new(x, y, w, h)
    }
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let (h, n) = (haystack.as_bytes(), needle.as_bytes());
    !n.is_empty() && n.len() <= h.len() && h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

/// Interactive Aurora Forge v5 title-bar window control button (`Proposal A: Forge Capsules`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChromeButton {
    Minimize,
    Maximize,
    Close,
}

/// Interactive 8-way window perimeter resize edge or corner zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResizeEdge {
    North,
    South,
    East,
    West,
    NorthEast,
    NorthWest,
    SouthEast,
    SouthWest,
}

impl ResizeEdge {
    /// Maps this edge or corner to its directional HiDPI [`CursorShape`].
    pub const fn cursor_shape(self) -> CursorShape {
        match self {
            Self::East | Self::West => CursorShape::ResizeEW,
            Self::North | Self::South => CursorShape::ResizeNS,
            Self::NorthWest | Self::SouthEast => CursorShape::ResizeNWSE,
            Self::NorthEast | Self::SouthWest => CursorShape::ResizeNESW,
        }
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

/// Directional window snapping / tiling mode triggered by edge drag or `Super`/`Alt` + arrows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowSnap {
    Left,
    Right,
    Maximize,
    Restore,
    TopLeft,
    TopRight,
    BottomLeft,
    BottomRight,
}

impl WindowSnap {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Left => "Snap Left",
            Self::Right => "Snap Right",
            Self::Maximize => "Maximize",
            Self::Restore => "Restore",
            Self::TopLeft => "Snap Top-Left",
            Self::TopRight => "Snap Top-Right",
            Self::BottomLeft => "Snap Bottom-Left",
            Self::BottomRight => "Snap Bottom-Right",
        }
    }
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum DragMode {
    Move {
        id: WindowId,
        off_x: i32,
        off_y: i32,
        origin_bounds: Rect,
        start_px: i32,
        start_py: i32,
        started_maximized: bool,
    },
    Resize {
        id: WindowId,
        edge: ResizeEdge,
        start_px: i32,
        start_py: i32,
        start_bounds: Rect,
        last_resize_emit_ms: u64,
        last_resize_emit_size: (u32, u32),
    },
    CanvasSelect {
        id: WindowId,
        node_id: NodeId,
        start_cx: i32,
        start_cy: i32,
        last_cx: i32,
        last_cy: i32,
        dragged: bool,
    },
    FileDrop {
        source_win: WindowId,
        path: String,
        start_px: i32,
        start_py: i32,
        active: bool,
    },
    VolumeSlider {
        is_drawer: bool,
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
    pub workspace: u8,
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
    pub workspace: u8,
    pub restore_bounds: Option<Rect>,
    pub flags: u8,
    pub tree: SemanticTree,
    pub client_surface: Option<Surface>,
}

impl Window {
    /// Returns this window's client content rectangle in desktop coordinates.
    ///
    /// Frameless and fullscreen windows expose their full outer bounds as client space;
    /// standard decorated windows inset inside [`WindowChrome`].
    pub const fn client_rect(&self) -> Rect {
        super::chrome::v5_client_rect(self.bounds, self.flags, 100)
    }

    /// Returns this window's [`WindowFlags`] bitmask wrapper.
    pub const fn window_flags(&self) -> WindowFlags {
        WindowFlags(self.flags)
    }

    /// Returns `true` when all bits in `mask` are set on this window.
    pub const fn has_flag(&self, mask: u8) -> bool {
        (self.flags & mask) == mask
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
        id: "new_terminal",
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

pub(super) const CTX_MENU_W: u32 = 204;
pub(super) const CTX_MENU_ROW_H: u32 = 26;
pub(super) const CTX_MENU_PAD: u32 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DesktopContextMenu {
    pub(super) rect: Rect,
    pub(super) scale_pct: u32,
}

impl DesktopContextMenu {
    pub(super) fn at(px: i32, py: i32, work: Rect, scale_pct: u32) -> Self {
        let w = dp(CTX_MENU_W, scale_pct).min(work.w.saturating_sub(dp(8, scale_pct)).max(100));
        let row_h = dp(CTX_MENU_ROW_H, scale_pct);
        let pad = dp(CTX_MENU_PAD, scale_pct);
        let margin = dp(4, scale_pct) as i32;
        let total_h = (DESKTOP_CONTEXT_ITEMS.len() as u32) * row_h + pad * 2;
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
            rect: Rect::new(x, y, w, total_h),
            scale_pct,
        }
    }

    pub(super) fn item_rect(&self, idx: usize) -> Rect {
        let pad = dp(CTX_MENU_PAD, self.scale_pct);
        let row_h = dp(CTX_MENU_ROW_H, self.scale_pct);
        Rect::new(
            self.rect.x + pad as i32,
            self.rect.y + pad as i32 + (idx as i32) * (row_h as i32),
            self.rect.w.saturating_sub(pad * 2),
            row_h,
        )
    }

    pub(super) fn hit_item(&self, px: i32, py: i32) -> Option<&'static str> {
        self.hit_item_index(px, py)
            .map(|idx| DESKTOP_CONTEXT_ITEMS[idx].id)
    }

    pub(super) fn hit_item_index(&self, px: i32, py: i32) -> Option<usize> {
        (0..DESKTOP_CONTEXT_ITEMS.len()).find(|&idx| self.item_rect(idx).contains_point(px, py))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct AltTabState {
    pub(super) order: Vec<WindowId>,
    pub(super) index: usize,
    pub(super) original: Option<WindowId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TrayPopup {
    Volume,
    Calendar,
}

pub(super) const VOL_POPUP_W: u32 = 212;
pub(super) const VOL_POPUP_H: u32 = 114;
pub(super) const CAL_POPUP_W: u32 = 236;
pub(super) const CAL_POPUP_H: u32 = 216;

/// Initial software typematic key-repeat delay in milliseconds (`400 ms`).
pub const KEY_REPEAT_DELAY_MS: u64 = 400;
/// Steady-state software typematic key-repeat interval in milliseconds (`33 ms` ~ 30 Hz).
pub const KEY_REPEAT_INTERVAL_MS: u64 = 33;

/// Tracks physical Left/Right modifier keys and CapsLock hold state separately so releasing one
/// side never drops the other and repeated key-down reports never double-toggle CapsLock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct ModifierKeysState {
    pub(super) left_shift: bool,
    pub(super) right_shift: bool,
    pub(super) left_ctrl: bool,
    pub(super) right_ctrl: bool,
    pub(super) left_alt: bool,
    pub(super) right_alt: bool,
    pub(super) left_meta: bool,
    pub(super) right_meta: bool,
    pub(super) caps_lock_down: bool,
}

impl ModifierKeysState {
    /// Updates physical modifier state for `code` and synchronizes `mods`.
    /// Returns `true` when `code` was a modifier or CapsLock key.
    pub(super) fn apply(
        &mut self,
        code: u16,
        pressed: bool,
        mods: &mut crate::input::Modifiers,
    ) -> bool {
        use crate::input::{
            KEY_CAPSLOCK, KEY_LEFTALT, KEY_LEFTCTRL, KEY_LEFTMETA, KEY_LEFTSHIFT, KEY_RIGHTALT,
            KEY_RIGHTCTRL, KEY_RIGHTMETA, KEY_RIGHTSHIFT,
        };
        match code {
            KEY_LEFTSHIFT => self.left_shift = pressed,
            KEY_RIGHTSHIFT => self.right_shift = pressed,
            KEY_LEFTCTRL => self.left_ctrl = pressed,
            KEY_RIGHTCTRL => self.right_ctrl = pressed,
            KEY_LEFTALT => self.left_alt = pressed,
            KEY_RIGHTALT => self.right_alt = pressed,
            KEY_LEFTMETA => self.left_meta = pressed,
            KEY_RIGHTMETA => self.right_meta = pressed,
            KEY_CAPSLOCK => {
                if pressed && !self.caps_lock_down {
                    mods.caps_lock = !mods.caps_lock;
                }
                self.caps_lock_down = pressed;
                return true;
            }
            _ => return false,
        }
        mods.shift = self.left_shift || self.right_shift;
        mods.ctrl = self.left_ctrl || self.right_ctrl;
        mods.alt = self.left_alt;
        mods.altgr = self.right_alt;
        mods.meta = self.left_meta || self.right_meta;
        true
    }
}

/// Software typematic key-repeat timer driven by [`super::Desktop::tick_key_repeat`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct KeyRepeatState {
    pub(super) code: Option<u16>,
    pub(super) next_fire_ms: u64,
}

impl KeyRepeatState {
    pub(super) fn arm(&mut self, code: u16, now_ms: u64) {
        if self.code == Some(code) {
            self.next_fire_ms = now_ms.saturating_add(KEY_REPEAT_INTERVAL_MS);
        } else {
            self.code = Some(code);
            self.next_fire_ms = now_ms.saturating_add(KEY_REPEAT_DELAY_MS);
        }
    }

    pub(super) fn release(&mut self, code: u16) {
        if self.code == Some(code) {
            self.code = None;
        }
    }

    pub(super) fn cancel(&mut self) {
        self.code = None;
    }

    pub(super) const fn is_active(&self) -> bool {
        self.code.is_some()
    }

    pub(super) fn poll_due(&mut self, now_ms: u64) -> Option<u16> {
        let code = self.code?;
        if now_ms < self.next_fire_ms {
            return None;
        }
        let next = self.next_fire_ms.saturating_add(KEY_REPEAT_INTERVAL_MS);
        self.next_fire_ms = if next <= now_ms {
            now_ms.saturating_add(KEY_REPEAT_INTERVAL_MS)
        } else {
            next
        };
        Some(code)
    }
}

pub(super) const fn is_repeatable_key_kind(kind: crate::input::KeyKind) -> bool {
    use crate::input::KeyKind;
    matches!(
        kind,
        KeyKind::Char(_)
            | KeyKind::Backspace
            | KeyKind::Delete
            | KeyKind::Enter
            | KeyKind::Left
            | KeyKind::Right
            | KeyKind::Up
            | KeyKind::Down
            | KeyKind::Home
            | KeyKind::End
            | KeyKind::PageUp
            | KeyKind::PageDown
            | KeyKind::Tab
    )
}
