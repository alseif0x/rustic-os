// SPDX-License-Identifier: Apache-2.0
//! Multi-window semantic-first compositor, window chrome rendering, action dispatch,
//! and strictly bounded authorized visual capture (`ADR-0006`, `R09`).

mod a11y;
pub mod chrome;
pub mod control_center;
pub mod damage_render;
mod input;
pub mod mission_control;
mod overlays;
pub mod quick_drawer;
mod render;
pub mod shell_bar;
mod shell_bar_draw;
pub mod shell_state;
pub mod shell_theme;
pub mod snap_tiling;
pub mod trusted;
mod types;

pub use a11y::*;
pub use chrome::*;
pub use control_center::*;
pub use quick_drawer::*;
pub use shell_bar::*;
pub use shell_state::*;
pub use shell_theme::*;
pub use trusted::*;
pub use types::*;

use alloc::string::String;
use alloc::vec::Vec;

use crate::blur::CachedBlurWallpaper;
use crate::color::Color;
use crate::font::TextStats;
use crate::glyph_atlas::{AtlasStats, FontFamily, TypographyEngine};
use crate::gradient::WallpaperPreset;
use crate::icons::{CursorShape, IconAtlas};
use crate::input::{DeadKey, Keymap, Modifiers, PointerState};
use crate::semantic::{NodeId, Role, SemanticTree, WindowId};
use crate::shadow::{ShadowCache, ShadowElevation};
use crate::surface::{CaptureResult, DamageTracker, Rect, Surface};

use damage_render::{
    CursorSaveUnder, insert_window_z_order, resolve_window_bounds,
    validate_window_bounds_with_flags,
};
use render::{days_in_month, render_v5_window_complete};

/// Software multi-window desktop compositor with semantic-first rendering and bounded capture.
#[derive(Clone, Debug)]
pub struct Desktop {
    surface: Surface,
    typography: TypographyEngine,
    windows: Vec<Window>,
    next_window_id: WindowId,
    damage: DamageTracker,
    last_damage: Vec<Rect>,
    pointer: PointerState,
    modifiers: Modifiers,
    /// Keyboard navigation is in use, so the focused control must show its ring.
    focus_visible: bool,
    keymap: Keymap,
    dead_key: Option<DeadKey>,
    drag: Option<DragMode>,
    cursor_save: CursorSaveUnder,
    cursor_shape: CursorShape,
    cursor_only_dirty: bool,
    full_dirty: bool,
    full_renders: u64,
    cursor_fast_renders: u64,
    icon_atlas: IconAtlas,
    shadow_cache: ShadowCache,
    shell_config: ShellConfig,
    wallpaper_cache: Option<Surface>,
    wallpaper_blur: Option<CachedBlurWallpaper>,
    wallpaper_dirty: bool,
    wallpaper_explicit: bool,
    hovered_chrome_btn: Option<(WindowId, ChromeButton)>,
    hovered_dock_idx: Option<usize>,
    dock_edge_reveal: bool,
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
    active_workspace: u8,
    snap_preview: Option<WindowSnap>,
    power_status: Option<PowerStatus>,
    a11y: A11yConfig,
    scale_pct: u16,
    monitors: Vec<MonitorDesc>,
    sr_log: Vec<ScreenReaderEntry>,
    next_sr_seq: u64,
    pub(super) m92: ShellOverlayState,
    pub(super) trusted_prompt: TrustedPromptState,
    super_tap_clean: bool,
    paired_resize_partners: Vec<WindowId>,
}

impl Desktop {
    /// Creates a new `width x height` desktop surface and marks the initial frame dirty.
    pub fn new(width: u32, height: u32) -> Self {
        let surface = Surface::new(width, height, Color::DESKTOP_BG);
        let mut damage = DamageTracker::new();
        damage.mark_dirty(surface.bounds());
        Self {
            surface,
            typography: TypographyEngine::new(),
            windows: Vec::new(),
            next_window_id: 1,
            damage,
            last_damage: Vec::new(),
            pointer: PointerState::default(),
            modifiers: Modifiers::default(),
            focus_visible: false,
            keymap: Keymap::Us,
            dead_key: None,
            drag: None,
            cursor_save: CursorSaveUnder::new(),
            cursor_shape: CursorShape::Arrow,
            cursor_only_dirty: false,
            full_dirty: true,
            full_renders: 0,
            cursor_fast_renders: 0,
            icon_atlas: IconAtlas::new(),
            shadow_cache: ShadowCache::new(12, ShadowElevation::Window),
            shell_config: ShellConfig::default(),
            wallpaper_cache: None,
            wallpaper_blur: None,
            wallpaper_dirty: true,
            wallpaper_explicit: false,
            hovered_chrome_btn: None,
            hovered_dock_idx: None,
            dock_edge_reveal: false,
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
            active_workspace: 0,
            snap_preview: None,
            power_status: None,
            a11y: A11yConfig::default(),
            scale_pct: 100,
            monitors: Self::default_monitors(width, height),
            sr_log: Vec::new(),
            next_sr_seq: 1,
            m92: ShellOverlayState::default(),
            trusted_prompt: TrustedPromptState::new(),
            super_tap_clean: false,
            paired_resize_partners: Vec::new(),
        }
    }

    /// Returns live system-wide TrueType glyph atlas telemetry.
    pub fn typography_stats(&self) -> AtlasStats {
        self.typography.stats()
    }

    /// Measures `(width, height)` in pixels of single-line UI chrome text (`FontFamily::Sans`).
    pub fn measure_ui_text(&self, text: &str) -> (u32, u32) {
        self.typography
            .measure_text(FontFamily::Sans, self.ui_font_px(), text)
    }

    /// Renders app scene text onto an offscreen client `surface` using the shared LRU glyph atlas.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_scene_text(
        &mut self,
        surface: &mut Surface,
        family: FontFamily,
        px_size: u32,
        x: i32,
        y: i32,
        color: Color,
        text: &str,
        clip: Option<Rect>,
    ) -> TextStats {
        self.typography
            .draw_text(surface, family, px_size, x, y, color, text, clip)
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

    /// Returns the active Aurora Forge v5 [`ShellConfig`].
    pub const fn shell_config(&self) -> ShellConfig {
        self.shell_config
    }

    /// Computes the active [`ShellPalette`] for the current theme, accent, and high-contrast state.
    pub const fn shell_palette(&self) -> ShellPalette {
        ShellPalette::from_config(self.theme, self.shell_config, self.a11y.high_contrast)
    }

    /// Replaces the active Aurora Forge v5 [`ShellConfig`] and schedules a full repaint.
    pub fn set_shell_config(&mut self, cfg: ShellConfig) {
        if cfg.wallpaper != self.shell_config.wallpaper {
            self.wallpaper_dirty = true;
            self.wallpaper_explicit = true;
        }
        if cfg != self.shell_config {
            self.shell_config = cfg;
            self.hovered_dock_idx = None;
            self.dock_edge_reveal = false;
            self.mark_full_dirty();
        }
    }

    /// Applies a masked `u64` wire shell configuration patch (bits `48..54` = update mask matching
    /// `apps/compositor/src/wire/ext.rs`: accent, wallpaper, layout, top bar, controls, theme).
    pub fn set_shell_config_packed(&mut self, packed: u64) {
        if ((packed >> 48) & 0xFF) == 0 {
            return;
        }
        let prev_wp = self.shell_config.wallpaper;
        let (next_cfg, wp_explicit, theme_opt) = self.shell_config.apply_packed_patch(packed);
        if wp_explicit {
            self.wallpaper_explicit = true;
            if next_cfg.wallpaper != prev_wp {
                self.wallpaper_dirty = true;
            }
        }
        self.shell_config = next_cfg;
        self.hovered_dock_idx = None;
        self.dock_edge_reveal = false;
        self.m92.snap_assist = None;
        self.m92.top_snap_bar_active = false;
        self.m92.top_snap_bar_hover = None;
        self.m92.overview_drag = None;
        if let Some(t) = theme_opt {
            self.set_theme(t);
        }
        self.mark_full_dirty();
    }

    /// Returns the currently hovered Proposal A Forge Capsule `(window_id, button)`, if any.
    pub const fn hovered_chrome_button(&self) -> Option<(WindowId, ChromeButton)> {
        self.hovered_chrome_btn
    }

    /// Returns the currently hovered Dock/Taskbar tile index, if any.
    pub const fn hovered_dock_index(&self) -> Option<usize> {
        self.hovered_dock_idx
    }

    /// Returns whether bottom-edge hover reveal is currently keeping an auto-dodged Dock visible.
    pub const fn dock_edge_revealed(&self) -> bool {
        self.dock_edge_reveal
    }

    /// Returns the active desktop visual theme (`ThemeMode::Dark` or `ThemeMode::Light`).
    pub const fn theme(&self) -> ThemeMode {
        self.theme
    }

    /// Switches the active desktop visual theme, swapping a dark wallpaper for `AlabasterDawn` and back
    /// unless a wallpaper was explicitly overridden, and repaints the full desktop surface.
    pub fn set_theme(&mut self, theme: ThemeMode) {
        self.theme = theme;
        if !self.wallpaper_explicit {
            match (theme, self.shell_config.wallpaper) {
                (ThemeMode::Light, WallpaperPreset::EmberDusk | WallpaperPreset::NordicFjord) => {
                    self.shell_config.wallpaper = WallpaperPreset::AlabasterDawn;
                    self.wallpaper_dirty = true;
                }
                (ThemeMode::Dark, WallpaperPreset::AlabasterDawn) => {
                    self.shell_config.wallpaper = WallpaperPreset::default();
                    self.wallpaper_dirty = true;
                }
                _ => {}
            }
        }
        self.mark_full_dirty();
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
            self.mark_shell_bars_dirty();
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

    /// Updates the live ACPI power/battery/thermal telemetry rendered in the Battery tray icon.
    pub fn set_power_status(&mut self, power: Option<PowerStatus>) {
        if power != self.power_status {
            self.power_status = power;
            self.mark_shell_bars_dirty();
        }
    }

    /// Returns the currently displayed taskbar power telemetry, if published.
    pub const fn power_status(&self) -> Option<PowerStatus> {
        self.power_status
    }

    /// Returns the Battery tray indicator rectangle when live ACPI power telemetry is published.
    pub fn power_pill_rect(&self) -> Option<Rect> {
        self.power_status?;
        self.tray_icon_rect(3)
    }

    /// Returns the clickable shell clock rectangle (Top Bar in `FloatingDock` or bottom bar in `FullTaskbar`).
    pub fn clock_rect(&self) -> Option<Rect> {
        self.top_bar_clock_rect()
            .or_else(|| shell_bar::full_taskbar_clock_rect(self))
    }

    /// Returns the desktop rectangle of a monochrome system-tray icon by legacy or v5 name
    /// (`"approvals"`/`"guard"`, `"net"`/`"wifi"`, `"volume"`, `"battery"`, `"settings"`/`"sliders"`, `"power"`/`"more"`).
    pub fn tray_button_rect(&self, id: &str) -> Option<Rect> {
        let idx = match id {
            "approvals" | "guard" | "agents" => 0,
            "net" | "wifi" => 1,
            "volume" => 2,
            "battery" => 3,
            "settings" | "sliders" => 4,
            "power" | "more" => 5,
            _ => return None,
        };
        self.tray_icon_rect(idx)
    }

    /// Pushes a bounded on-screen toast notification onto the top-right desktop overlay.
    /// Records every notification in the Quick Access Drawer inbox; suppresses floating toasts
    /// while Do Not Disturb is active.
    pub fn push_notification(&mut self, title: String, body: String) -> u64 {
        let id = self.next_notification_id;
        self.next_notification_id = self.next_notification_id.saturating_add(1);
        let note = DesktopNotification { id, title, body };
        self.m92.record_notification(note.clone());
        if !self.m92.do_not_disturb {
            if self.notifications.len() >= MAX_NOTIFICATIONS {
                self.notifications.remove(0);
            }
            self.notifications.push(note);
        }
        self.mark_full_dirty();
        id
    }

    /// Clears all active toast notifications.
    pub fn clear_notifications(&mut self) {
        if !self.notifications.is_empty() {
            self.notifications.clear();
            self.mark_full_dirty();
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
        self.m92.record_clipboard(&self.clipboard);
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

    /// Dynamically resizes the desktop surface (e.g. after a live VirtIO-GPU modeset),
    /// clamping pointer coordinates and open windows into the new workspace area.
    pub fn resize_desktop(&mut self, width: u32, height: u32) -> bool {
        if width < 320 || height < 240 {
            return false;
        }
        if self.surface.width() == width && self.surface.height() == height {
            return true;
        }
        self.surface = Surface::new(width, height, self.shell_palette().canvas_bg);
        self.wallpaper_dirty = true;
        self.pointer.x = self.pointer.x.clamp(0, width.saturating_sub(1) as i32);
        self.pointer.y = self.pointer.y.clamp(0, height.saturating_sub(1) as i32);
        self.cursor_save.clear();
        self.context_menu = None;
        self.tray_popup = None;
        self.snap_preview = None;
        self.hovered_chrome_btn = None;
        self.hovered_dock_idx = None;
        self.dock_edge_reveal = false;
        self.m92.snap_assist = None;
        self.m92.top_snap_bar_active = false;
        self.m92.top_snap_bar_hover = None;
        self.m92.overview_drag = None;

        let work = self.work_area();
        let work_h = work.h.max(80);
        for win in &mut self.windows {
            if (win.flags & WIN_FLAG_FULLSCREEN) != 0 {
                win.bounds = Rect::new(0, 0, width, height);
                continue;
            }
            if win.bounds.w > width {
                win.bounds.w = width.max(MIN_WINDOW_WIDTH.min(width));
            }
            if win.bounds.h > work_h {
                win.bounds.h = work_h.max(MIN_WINDOW_HEIGHT.min(work_h));
            }
            let max_x = width.saturating_sub(win.bounds.w) as i32;
            let max_y = work
                .bottom()
                .saturating_sub(win.bounds.h as i32)
                .max(work.y);
            win.bounds.x = win.bounds.x.clamp(0, max_x.max(0));
            win.bounds.y = win.bounds.y.clamp(work.y, max_y);
        }

        self.sync_primary_monitor(width, height);
        self.maybe_apply_workspace_tiling();
        self.damage.clear();
        self.mark_full_dirty();
        true
    }

    /// Returns the most recently composited desktop surface.
    pub fn surface(&self) -> &Surface {
        &self.surface
    }

    /// Returns the pending damage tracker.
    pub fn damage(&self) -> &DamageTracker {
        &self.damage
    }

    /// Returns the active shell bar rectangle (Dock/Taskbar if visible, otherwise Top Bar).
    pub fn status_bar_rect(&self) -> Rect {
        self.dock_rect()
            .or_else(|| self.top_bar_rect())
            .unwrap_or_default()
    }

    /// Returns the active virtual desktop index (`0..WORKSPACE_COUNT`).
    pub const fn active_workspace(&self) -> u8 {
        self.active_workspace
    }

    /// Returns the active edge-drag snap preview zone, if dragging a window against a screen edge.
    pub const fn snap_preview(&self) -> Option<WindowSnap> {
        self.snap_preview
    }

    /// Returns the file path currently being dragged across windows, if an active file drag is underway.
    pub fn file_drag_active(&self) -> Option<&str> {
        match &self.drag {
            Some(DragMode::FileDrop {
                path, active: true, ..
            }) => Some(path.as_str()),
            _ => None,
        }
    }

    /// Returns the clickable shell indicator rectangle for virtual desktop `ws` (`0..WORKSPACE_COUNT`).
    pub fn workspace_button_rect(&self, ws: u8) -> Option<Rect> {
        self.workspace_dot_rect(ws as usize)
    }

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
        for w in &mut self.windows {
            w.active = false;
        }
        if let Some(top) = self
            .windows
            .iter_mut()
            .rev()
            .find(|w| w.visible && w.workspace == ws)
        {
            top.active = true;
        }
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
            if let Some(next) = self
                .windows
                .iter_mut()
                .rev()
                .find(|w| w.visible && w.workspace == self.active_workspace)
            {
                next.active = true;
            }
        }
        self.maybe_apply_workspace_tiling();
        self.mark_full_dirty();
        Ok(())
    }

    /// Computes exact target desktop bounds for any [`WindowSnap`] tiling zone inside [`Self::work_area`].
    pub fn snap_bounds(&self, snap: WindowSnap) -> Rect {
        let work = self.work_area();
        let desk_w = work.w.max(MIN_WINDOW_WIDTH);
        let work_h = work.h.max(MIN_WINDOW_HEIGHT);
        let half_w = (desk_w / 2).max(MIN_WINDOW_WIDTH);
        let right_w = desk_w.saturating_sub(half_w).max(MIN_WINDOW_WIDTH);
        let right_x = work.x + desk_w.saturating_sub(right_w) as i32;
        let half_h = (work_h / 2).max(MIN_WINDOW_HEIGHT);
        let bot_h = work_h.saturating_sub(half_h).max(MIN_WINDOW_HEIGHT);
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
        let bounds = resolve_window_bounds(self.width(), self.height(), x, y, w, h, flags);
        validate_window_bounds_with_flags(bounds, flags)?;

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
                    self.full_dirty = true;
                    self.damage.mark_dirty(clamped);
                }
            }
        }

        let client_rect = chrome::v5_client_rect(bounds, flags, 100);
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

        self.maybe_apply_workspace_tiling();
        self.mark_clamped_dirty(bounds);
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

        let desktop_bounds = self.surface.bounds();
        for existing in &mut self.windows {
            if existing.active {
                existing.active = false;
                if let Some(clamped) = existing.bounds.intersect(desktop_bounds) {
                    self.full_dirty = true;
                    self.damage.mark_dirty(clamped);
                }
            }
        }

        let mut win = self.windows.remove(pos);
        let was_hidden = !win.visible;
        let target_ws = win.workspace;
        let switched_ws = target_ws != self.active_workspace;
        if switched_ws {
            self.active_workspace = target_ws;
        }
        win.visible = true;
        win.active = true;
        let bounds = win.bounds;
        insert_window_z_order(&mut self.windows, win);
        if was_hidden || switched_ws {
            self.maybe_apply_workspace_tiling();
        }

        if switched_ws {
            self.mark_full_dirty();
        } else {
            self.mark_clamped_dirty(bounds);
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
        self.windows[pos].visible = false;
        self.windows[pos].active = false;
        if self.hovered_chrome_btn.is_some_and(|(wid, _)| wid == id) {
            self.hovered_chrome_btn = None;
        }
        self.mark_clamped_dirty(old_bounds);
        if let Some(next) = self
            .windows
            .iter_mut()
            .rev()
            .find(|w| w.visible && w.workspace == self.active_workspace)
        {
            next.active = true;
            let nb = next.bounds;
            self.mark_clamped_dirty(nb);
        }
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
        let new_bounds = if let Some(saved) = self.windows[pos].restore_bounds.take() {
            saved
        } else {
            self.windows[pos].restore_bounds = Some(old_bounds);
            self.snap_bounds(WindowSnap::Maximize)
        };
        self.windows[pos].bounds = new_bounds;
        self.windows[pos].visible = true;
        let new_client = self.windows[pos].client_rect();
        let root_id = self.windows[pos].tree.root;
        if let Some(root_node) = self.windows[pos].tree.get_mut(root_id) {
            root_node.bounds = Rect::new(0, 0, new_client.w, new_client.h);
        }
        self.mark_clamped_dirty(old_bounds);
        self.mark_clamped_dirty(new_bounds);
        self.mark_shell_bars_dirty();
        Ok(new_bounds)
    }

    /// Snaps window `id` to half-screen, quadrant, maximized workspace, or restores pre-snap bounds.
    pub fn snap_window(&mut self, id: WindowId, snap: WindowSnap) -> Result<Rect, UiError> {
        let Some(pos) = self.windows.iter().position(|w| w.id == id) else {
            return Err(UiError::WindowNotFound);
        };
        let old_bounds = self.windows[pos].bounds;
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
        let new_client = self.windows[pos].client_rect();
        let root_id = self.windows[pos].tree.root;
        if let Some(root_node) = self.windows[pos].tree.get_mut(root_id) {
            root_node.bounds = Rect::new(0, 0, new_client.w, new_client.h);
        }
        self.mark_clamped_dirty(old_bounds);
        self.mark_clamped_dirty(new_bounds);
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
        self.mark_clamped_dirty(removed.bounds);

        let next_bounds = if removed.active {
            self.windows
                .iter_mut()
                .rev()
                .find(|w| w.visible && w.workspace == self.active_workspace)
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
        let max_x = self.surface.width().saturating_sub(40) as i32;
        let max_y = work.bottom().saturating_sub(40).max(work.y);
        let min_y = work.y.min(old_bounds.y);
        let clamped_x = x.clamp(0, max_x);
        let clamped_y = y.clamp(min_y, max_y);
        if old_bounds.x == clamped_x && old_bounds.y == clamped_y {
            return Ok(());
        }
        self.windows[pos].bounds.x = clamped_x;
        self.windows[pos].bounds.y = clamped_y;
        let new_bounds = self.windows[pos].bounds;
        self.mark_clamped_dirty(old_bounds);
        self.mark_clamped_dirty(new_bounds);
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

        let min_w = MIN_WINDOW_WIDTH.min(desktop_w);
        let max_w = desktop_w.saturating_sub(origin_x).clamp(min_w, desktop_w);
        let min_h = MIN_WINDOW_HEIGHT.min(usable_bottom);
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
        let win = &mut self.windows[pos];
        win.bounds = new_bounds;
        let new_client = win.client_rect();
        let root_id = win.tree.root;
        if let Some(root_node) = win.tree.get_mut(root_id) {
            root_node.bounds = Rect::new(0, 0, new_client.w, new_client.h);
        }

        self.mark_clamped_dirty(old_bounds);
        self.mark_clamped_dirty(new_bounds);
        if self.top_bar_is_docked() != was_docked || self.dock_is_hidden() != was_dock_hidden {
            self.mark_shell_bars_dirty();
        }
        Ok(new_bounds)
    }

    /// Returns the Dock/Taskbar launcher icon rectangle for `id`, if visible.
    pub fn launcher_button_rect(&self, id: &str) -> Option<Rect> {
        self.dock_launcher_rect_by_id(id)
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
                    .find(|w| w.visible && w.workspace == self.active_workspace)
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
        self.maybe_apply_workspace_tiling();
        self.mark_clamped_dirty(bounds);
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
        let client_rect = self.windows[pos].client_rect();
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
        let bounds = self.windows[pos].bounds;
        self.mark_clamped_dirty(bounds);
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
        if self.can_fast_cursor_render() {
            self.render_cursor_fast_path();
            return (&self.surface, &self.last_damage);
        }

        self.enqueue_pending_cursor_damage();
        self.last_damage = self.damage.take_damage();
        if self.last_damage.is_empty() && !self.full_dirty {
            self.cursor_only_dirty = false;
            return (&self.surface, &self.last_damage);
        }

        self.cursor_save.clear();
        self.ensure_wallpaper_cache();
        let palette = self.shell_palette();
        if self.a11y.high_contrast {
            self.surface.clear(palette.canvas_bg);
        } else if let Some(ref wp) = self.wallpaper_cache {
            self.surface.pixels_mut().copy_from_slice(wp.pixels());
        } else {
            self.surface.clear(palette.canvas_bg);
        }

        if self.m92.active_overlay == ShellOverlayKind::MissionControl {
            self.render_mission_control();
            shell_bar::render_shell_bars_for_overview(self);
        } else {
            let a11y = self.a11y;
            let scale_pct = self.scale_pct;
            let controls_side = self.shell_config.controls_side;
            let hovered = self.hovered_chrome_btn;
            let modes: Vec<WindowCornerMode> = self
                .windows
                .iter()
                .map(|w| self.window_corner_mode(w))
                .collect();
            for (win, corner_mode) in self.windows.iter().zip(modes) {
                if win.visible && win.workspace == self.active_workspace {
                    let hovered_btn = hovered.and_then(|(wid, b)| (wid == win.id).then_some(b));
                    let ring_a11y = A11yConfig {
                        focus_ring: a11y.focus_ring && (self.focus_visible || a11y.high_contrast),
                        ..a11y
                    };
                    render_v5_window_complete(
                        &mut self.surface,
                        &mut self.typography,
                        &mut self.icon_atlas,
                        &mut self.shadow_cache,
                        &palette,
                        win,
                        corner_mode,
                        controls_side,
                        hovered_btn,
                        ring_a11y,
                        scale_pct,
                    );
                }
            }
            self.render_snap_preview();
            self.render_snap_assist();
            self.render_top_snap_bar();
            shell_bar::render_shell_bars(self);
        }
        self.render_notifications();
        self.render_m92_overlays();
        self.render_alt_tab_switcher();
        self.render_context_menu();
        self.render_tray_popup();
        self.render_a11y_pill();
        self.render_magnifier_lens();
        self.render_file_drag_ghost();
        self.render_trusted_prompt();
        self.finish_full_render_cursor();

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
        if self.has_trusted_prompt() {
            return Err(UiError::Denied);
        }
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
        let a11y = self.a11y;
        let scale_pct = self.scale_pct;
        let palette = self.shell_palette();
        let controls_side = self.shell_config.controls_side;
        let corner_mode = self.window_corner_mode(&self.windows[win_pos]);
        let orig_bounds = self.windows[win_pos].bounds;
        self.windows[win_pos].bounds = Rect::new(
            orig_bounds.x.saturating_sub(requested_rect.x),
            orig_bounds.y.saturating_sub(requested_rect.y),
            orig_bounds.w,
            orig_bounds.h,
        );
        render_v5_window_complete(
            &mut isolated,
            &mut self.typography,
            &mut self.icon_atlas,
            &mut self.shadow_cache,
            &palette,
            &self.windows[win_pos],
            corner_mode,
            controls_side,
            None,
            a11y,
            scale_pct,
        );
        self.windows[win_pos].bounds = orig_bounds;

        let local = Rect::new(0, 0, requested_rect.w, requested_rect.h);
        let mut result = isolated
            .capture_region(local, Color::DESKTOP_BG)
            .ok_or(UiError::OutOfBounds)?;
        result.rect = requested_rect;
        Ok(result)
    }

    pub(super) fn mark_clamped_dirty(&mut self, rect: Rect) {
        if let Some(clamped) = rect.intersect(self.surface.bounds()) {
            self.full_dirty = true;
            self.damage.mark_dirty(clamped);
        }
    }

    pub(super) fn mark_shell_bars_dirty(&mut self) {
        let scale = u32::from(self.scale_pct);
        let top_h = dp(TOP_BAR_HEIGHT_DP + 10, scale).min(self.height());
        let bot_h = dp(DOCK_HEIGHT_DP + 16, scale).min(self.height());
        self.mark_clamped_dirty(Rect::new(0, 0, self.width(), top_h));
        self.mark_clamped_dirty(Rect::new(
            0,
            self.height().saturating_sub(bot_h) as i32,
            self.width(),
            bot_h,
        ));
    }

    fn mark_cursor_dirty(&mut self) {
        self.cursor_only_dirty = true;
    }
}
