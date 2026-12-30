// SPDX-License-Identifier: Apache-2.0
//! Multi-window semantic-first compositor, window chrome rendering, action dispatch,
//! and strictly bounded authorized visual capture (`ADR-0006`, `R09`).

mod a11y;
pub mod chrome;
pub mod control_center;
pub mod damage_render;
mod input;
mod keyboard_focus;
pub mod mission_control;
mod overlays;
mod pointer_drag;
pub mod quick_drawer;
mod render;
pub mod shell_bar;
mod shell_bar_draw;
pub mod shell_state;
pub mod shell_theme;
pub mod snap_tiling;
pub mod trusted;
mod types;
mod window_ops;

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
use crate::semantic::WindowId;
use crate::shadow::{ShadowCache, ShadowElevation};
use crate::surface::{CaptureResult, DamageTracker, Rect, Surface};

use damage_render::CursorSaveUnder;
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
            self.mark_shadowed_dirty(rect, ShadowElevation::Floating);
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

    /// Returns the Dock/Taskbar launcher icon rectangle for `id`, if visible.
    pub fn launcher_button_rect(&self, id: &str) -> Option<Rect> {
        self.dock_launcher_rect_by_id(id)
    }

    fn try_partial_repaint(&self) -> Option<(Rect, bool, bool, bool)> {
        if self.full_dirty
            || self.full_renders == 0
            || self.a11y.high_contrast
            || self.a11y.screen_reader
            || self.a11y.magnifier_pct > 100
            || self.wallpaper_cache.is_none()
            || self.m92.active_overlay != ShellOverlayKind::None
            || self.m92.drawer_slide_q16() > 0
            || self.m92.perf_hud_enabled
            || self.alt_tab.is_some()
            || self.context_menu.is_some()
            || self.tray_popup.is_some()
            || self.snap_preview.is_some()
            || self.has_trusted_prompt()
            || matches!(self.drag, Some(DragMode::FileDrop { active: true, .. }))
            || self.snap_assist_rect().is_some()
            || self.top_snap_bar_rect().is_some()
        {
            return None;
        }
        let screen = self.surface.bounds();
        let mut repaint = damage_render::damage_union(&self.last_damage)?.intersect(screen)?;
        let scale = u32::from(self.scale_pct);
        let top_band = if self.shell_config.layout_mode == ShellLayoutMode::FloatingDock
            && !shell_bar::top_bar_is_hidden(self)
        {
            Rect::new(0, 0, screen.w, shell_theme::dp(80, scale).min(screen.h))
        } else {
            Rect::default()
        };
        let bot_h = shell_theme::dp(128, scale).min(screen.h);
        let bottom_band = Rect::new(0, (screen.h - bot_h) as i32, screen.w, bot_h);

        let notif_band = if !self.notifications.is_empty() {
            let work = self.work_area();
            let cw = shell_theme::dp(348, scale).min(screen.w.saturating_sub(24));
            let ch = shell_theme::dp(56, scale);
            let pad = shell_theme::dp(32, scale);
            let total_h = (self.notifications.len() as u32)
                .saturating_mul(ch.saturating_add(shell_theme::dp(8, scale)))
                .saturating_add(pad.saturating_mul(2));
            let nx = (screen.w.saturating_sub(cw + shell_theme::dp(12, scale)) as i32)
                .saturating_sub(pad as i32);
            let ny = work.y + shell_theme::dp(12, scale) as i32 - pad as i32;
            Rect::new(nx, ny, cw.saturating_add(pad.saturating_mul(2)), total_h)
                .intersect(screen)
                .unwrap_or_default()
        } else {
            Rect::default()
        };

        let mut redraw_top = false;
        let mut redraw_bottom = false;
        let mut redraw_notifs = false;
        for _ in 0..3 {
            let mut changed = false;
            if !top_band.is_empty() && top_band.intersect(repaint).is_some() {
                redraw_top = true;
                if !repaint.contains_rect(top_band) {
                    repaint = repaint.union(top_band);
                    changed = true;
                }
            }
            if !bottom_band.is_empty() && bottom_band.intersect(repaint).is_some() {
                redraw_bottom = true;
                if !repaint.contains_rect(bottom_band) {
                    repaint = repaint.union(bottom_band);
                    changed = true;
                }
            }
            if !notif_band.is_empty() && notif_band.intersect(repaint).is_some() {
                redraw_notifs = true;
                if !repaint.contains_rect(notif_band) {
                    repaint = repaint.union(notif_band);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }

        let repaint_area = u64::from(repaint.w) * u64::from(repaint.h);
        let screen_area = u64::from(screen.w) * u64::from(screen.h);
        if screen_area == 0 || repaint_area.saturating_mul(4) >= screen_area.saturating_mul(3) {
            return None;
        }
        Some((repaint, redraw_top, redraw_bottom, redraw_notifs))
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

        self.ensure_wallpaper_cache();
        let palette = self.shell_palette();

        if let Some((repaint, redraw_top, redraw_bottom, redraw_notifs)) =
            self.try_partial_repaint()
        {
            let _ = self.cursor_save.restore(&mut self.surface);
            if let Some(ref wp) = self.wallpaper_cache {
                let stride = self.surface.width() as usize;
                let x0 = repaint.x as usize;
                let cols = repaint.w as usize;
                let y0 = repaint.y as usize;
                let rows = repaint.h as usize;
                let src = wp.pixels();
                let dst = self.surface.pixels_mut();
                for row in y0..(y0 + rows) {
                    let start = row * stride + x0;
                    dst[start..start + cols].copy_from_slice(&src[start..start + cols]);
                }
            }
            let a11y = self.a11y;
            let scale_pct = self.scale_pct;
            let controls_side = self.shell_config.controls_side;
            let hovered = self.hovered_chrome_btn;
            let pad = shell_theme::dp(48, u32::from(scale_pct)) as i32;
            let screen = self.surface.bounds();
            let modes: Vec<WindowCornerMode> = self
                .windows
                .iter()
                .map(|w| self.window_corner_mode(w))
                .collect();
            for (win, corner_mode) in self.windows.iter().zip(modes) {
                if !win.visible || win.workspace != self.active_workspace {
                    continue;
                }
                let wb = Rect::new(
                    win.bounds.x.saturating_sub(pad),
                    win.bounds.y.saturating_sub(pad),
                    win.bounds.w.saturating_add((pad as u32).saturating_mul(2)),
                    win.bounds.h.saturating_add((pad as u32).saturating_mul(2)),
                )
                .intersect(screen);
                if wb.is_none_or(|b| b.intersect(repaint).is_none()) {
                    continue;
                }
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
                    repaint,
                );
            }
            if redraw_top && self.shell_config.layout_mode == ShellLayoutMode::FloatingDock {
                shell_bar::render_top_bar(self);
            }
            if redraw_bottom {
                match self.shell_config.layout_mode {
                    ShellLayoutMode::FloatingDock => shell_bar::render_floating_dock(self),
                    ShellLayoutMode::FullTaskbar => shell_bar::render_full_taskbar(self),
                }
            }
            if redraw_notifs {
                self.render_notifications();
            }
            self.finish_full_render_cursor();
            return (&self.surface, &self.last_damage);
        }

        self.cursor_save.clear();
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
                    let full_clip = self.surface.bounds();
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
                        full_clip,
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
        let iso_bounds = isolated.bounds();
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
            iso_bounds,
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
            self.damage.mark_dirty(clamped);
        }
    }

    /// Marks `rect` expanded by its rendered [`ShadowElevation`] drop-shadow halo dirty.
    pub(super) fn mark_shadowed_dirty(&mut self, rect: Rect, elev: ShadowElevation) {
        self.mark_clamped_dirty(elev.expand_bounds(rect));
    }

    /// Marks a window's full visual footprint (outer chrome + elevation drop shadow) dirty so
    /// partial GOP blits cleanly erase and repaint drop shadows during move, resize, focus, and close.
    pub(super) fn mark_window_dirty(&mut self, bounds: Rect, flags: u8) {
        let elev = if (flags & WIN_FLAG_OVERLAY) != 0 {
            ShadowElevation::Floating
        } else {
            ShadowElevation::ActiveWindow
        };
        self.mark_shadowed_dirty(bounds, elev);
    }

    pub(super) fn mark_shell_bars_dirty(&mut self) {
        let scale = u32::from(self.scale_pct);
        let float_spec = ShadowElevation::Floating.spec();
        let shadow_pad = float_spec
            .blur_radius
            .saturating_add(float_spec.spread.unsigned_abs());
        let shadow_bot = shadow_pad.saturating_add(float_spec.offset_y.unsigned_abs());
        let top_h = dp(TOP_BAR_HEIGHT_DP + TOP_BAR_FLOAT_MARGIN_DP, scale)
            .saturating_add(shadow_bot)
            .min(self.height());
        let bot_h = dp(DOCK_HEIGHT_DP + DOCK_BOTTOM_MARGIN_DP, scale)
            .saturating_add(shadow_pad)
            .min(self.height());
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
