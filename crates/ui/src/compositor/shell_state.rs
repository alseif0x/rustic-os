// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 shell overlay, telemetry, snapping, auto-tiling, and animation state (`M92`).

use alloc::string::String;
use alloc::vec::Vec;

use crate::anim::{Q16_ONE, Tween};
use crate::input::KeyKind;
use crate::semantic::WindowId;
use crate::surface::Rect;

use super::{Desktop, DesktopNotification, DesktopOutcome, MAX_CLIPBOARD_BYTES, WORKSPACE_COUNT};
use crate::universal_clipboard::{Sensitivity, is_excluded_secret_text, wipe_string_buffer};

/// Maximum entries retained in the floating clipboard history (`Super+V`).
pub const MAX_CLIPBOARD_HISTORY: usize = 8;
/// Maximum notifications retained in the Quick Access Drawer inbox.
pub const MAX_INBOX_NOTIFICATIONS: usize = 16;
/// Hover dwell threshold (`350 ms`) over a window's Maximize Forge Capsule to open Snap Layouts.
pub const SNAP_HOVER_DWELL_MS: u64 = 350;

/// Active Aurora Forge v5 shell overlay (`M92`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum ShellOverlayKind {
    #[default]
    None = 0,
    ControlCenter = 1,
    QuickAccessDrawer = 2,
    MissionControl = 3,
    SnapLayoutsPicker = 4,
    ClipboardHistory = 5,
}

impl ShellOverlayKind {
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(Self::None),
            1 => Some(Self::ControlCenter),
            2 => Some(Self::QuickAccessDrawer),
            3 => Some(Self::MissionControl),
            4 => Some(Self::SnapLayoutsPicker),
            5 => Some(Self::ClipboardHistory),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ControlCenter => "control_center",
            Self::QuickAccessDrawer => "drawer",
            Self::MissionControl => "overview",
            Self::SnapLayoutsPicker => "snap_picker",
            Self::ClipboardHistory => "clipboard",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "none" | "close" | "off" => Some(Self::None),
            "control_center" | "control" | "cc" => Some(Self::ControlCenter),
            "drawer" | "quick_drawer" | "quick" | "qam" => Some(Self::QuickAccessDrawer),
            "overview" | "mission_control" | "mc" => Some(Self::MissionControl),
            "snap_picker" | "snap" | "layouts" => Some(Self::SnapLayoutsPicker),
            "clipboard" | "clip" => Some(Self::ClipboardHistory),
            _ => None,
        }
    }
}

/// Active tab inside the SteamOS-inspired Quick Access Drawer (`Super+Q` / Top Bar `•••`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum QuickDrawerTab {
    #[default]
    Performance = 0,
    AiCow = 1,
    Notifications = 2,
    Focus = 3,
}

impl QuickDrawerTab {
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(Self::Performance),
            1 => Some(Self::AiCow),
            2 => Some(Self::Notifications),
            3 => Some(Self::Focus),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Performance => "performance",
            Self::AiCow => "ai_cow",
            Self::Notifications => "notifications",
            Self::Focus => "focus",
        }
    }
}

/// System power profile selectable from the Quick Access Drawer (`POWER_CONTROL`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum PowerProfile {
    Powersave = 0,
    #[default]
    Balanced = 1,
    Performance = 2,
}

impl PowerProfile {
    pub const fn from_u8(val: u8) -> Self {
        match val {
            0 => Self::Powersave,
            2 => Self::Performance,
            _ => Self::Balanced,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Powersave => "powersave",
            Self::Balanced => "balanced",
            Self::Performance => "performance",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "powersave" | "low" => Some(Self::Powersave),
            "balanced" | "normal" => Some(Self::Balanced),
            "performance" | "perf" | "high" => Some(Self::Performance),
            _ => None,
        }
    }
}

/// Live system telemetry displayed in Control Center, Quick Access Drawer, and Mini Perf HUD.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShellTelemetry {
    pub cpu_pct: u8,
    pub ram_pct: u8,
    pub pending_approvals: u8,
    pub fps: u8,
    pub power_profile: PowerProfile,
    pub ssh_active: bool,
    pub cow_healthy: bool,
    pub net_online: bool,
    pub bt_enabled: bool,
    pub wifi_connected: bool,
    /// Negative Wi-Fi signal strength in dBm (e.g. `-52`), or `0` when unknown/disconnected.
    pub wifi_rssi: i8,
}

impl Default for ShellTelemetry {
    fn default() -> Self {
        Self {
            cpu_pct: 12,
            ram_pct: 28,
            pending_approvals: 0,
            fps: 60,
            power_profile: PowerProfile::Balanced,
            ssh_active: false,
            cow_healthy: true,
            net_online: true,
            bt_enabled: false,
            wifi_connected: false,
            wifi_rssi: 0,
        }
    }
}

impl ShellTelemetry {
    /// Packs live shell telemetry into a single `u64` wire word (bit 63 = valid marker).
    pub const fn pack_u64(self) -> u64 {
        let cpu = if self.cpu_pct > 100 {
            100
        } else {
            self.cpu_pct
        } as u64;
        let ram = if self.ram_pct > 100 {
            100
        } else {
            self.ram_pct
        } as u64;
        let appr = self.pending_approvals as u64;
        let fps = self.fps as u64;
        let prof = (self.power_profile as u64) & 0x3;
        let mut flags = prof;
        if self.ssh_active {
            flags |= 1 << 2;
        }
        if self.cow_healthy {
            flags |= 1 << 3;
        }
        if self.net_online {
            flags |= 1 << 4;
        }
        if self.bt_enabled {
            flags |= 1 << 5;
        }
        if self.wifi_connected {
            flags |= 1 << 6;
        }
        let rssi_abs: u64 = if self.wifi_rssi < 0 {
            let neg = -(self.wifi_rssi as i16);
            if neg > 127 { 127 } else { neg as u64 }
        } else {
            0
        };
        (1u64 << 63)
            | cpu
            | (ram << 8)
            | (appr << 16)
            | (fps << 24)
            | (flags << 32)
            | (rssi_abs << 40)
    }

    /// Unpacks a `u64` wire word into [`ShellTelemetry`] when bit 63 is set.
    pub const fn unpack_u64(word: u64) -> Option<Self> {
        if (word & (1u64 << 63)) == 0 {
            return None;
        }
        let raw_cpu = (word & 0xFF) as u8;
        let raw_ram = ((word >> 8) & 0xFF) as u8;
        let pending_approvals = ((word >> 16) & 0xFF) as u8;
        let fps = ((word >> 24) & 0xFF) as u8;
        let flags = (word >> 32) & 0xFF;
        let rssi_abs = ((word >> 40) & 0xFF) as u8;
        let wifi_rssi = if rssi_abs == 0 || rssi_abs > 127 {
            0i8
        } else {
            -(rssi_abs as i8)
        };
        Some(Self {
            cpu_pct: if raw_cpu > 100 { 100 } else { raw_cpu },
            ram_pct: if raw_ram > 100 { 100 } else { raw_ram },
            pending_approvals,
            fps,
            power_profile: PowerProfile::from_u8((flags & 0x3) as u8),
            ssh_active: (flags & (1 << 2)) != 0,
            cow_healthy: (flags & (1 << 3)) != 0,
            net_online: (flags & (1 << 4)) != 0,
            bt_enabled: (flags & (1 << 5)) != 0,
            wifi_connected: (flags & (1 << 6)) != 0,
            wifi_rssi,
        })
    }
}

/// Extended Windows 11-style snap layout zone (`M92`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtendedSnapZone {
    Left50,
    Right50,
    Left65,
    Right35,
    ThirdLeft,
    ThirdCenter,
    ThirdRight,
    TopLeft,
    TopRight,
    BottomLeft,
    BottomRight,
    Maximize,
}

impl ExtendedSnapZone {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Left50 => "Snap Left 50%",
            Self::Right50 => "Snap Right 50%",
            Self::Left65 => "Snap Left 65%",
            Self::Right35 => "Snap Right 35%",
            Self::ThirdLeft => "Snap Left Third",
            Self::ThirdCenter => "Snap Center Third",
            Self::ThirdRight => "Snap Right Third",
            Self::TopLeft => "Snap Top-Left",
            Self::TopRight => "Snap Top-Right",
            Self::BottomLeft => "Snap Bottom-Left",
            Self::BottomRight => "Snap Bottom-Right",
            Self::Maximize => "Maximize",
        }
    }

    pub const fn complement(self) -> Option<Self> {
        match self {
            Self::Left50 => Some(Self::Right50),
            Self::Right50 => Some(Self::Left50),
            Self::Left65 => Some(Self::Right35),
            Self::Right35 => Some(Self::Left65),
            Self::ThirdLeft => Some(Self::ThirdCenter),
            Self::ThirdCenter => Some(Self::ThirdRight),
            Self::ThirdRight => Some(Self::ThirdLeft),
            Self::TopLeft => Some(Self::TopRight),
            Self::TopRight => Some(Self::TopLeft),
            Self::BottomLeft => Some(Self::BottomRight),
            Self::BottomRight => Some(Self::BottomLeft),
            Self::Maximize => None,
        }
    }
}

/// Active Snap Assist overlay offering partner windows in the complementary free zone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapAssistState {
    pub anchor_win: WindowId,
    pub target_zone: ExtendedSnapZone,
    pub candidates: Vec<WindowId>,
}

/// Active drag of a window card inside Mission Control Overview onto a workspace thumbnail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OverviewDragState {
    pub win_id: WindowId,
    pub start_x: i32,
    pub start_y: i32,
}

/// Consolidated M92 shell overlay, snapping, auto-tiling, clipboard history, and animation state.
#[derive(Clone, Debug)]
pub struct ShellOverlayState {
    pub active_overlay: ShellOverlayKind,
    pub overlay_focus_idx: Option<usize>,
    pub drawer_tab: QuickDrawerTab,
    pub drawer_progress: Tween,
    pub anim_clock_ms: u64,
    pub reduced_motion: bool,
    pub perf_hud_enabled: bool,
    pub do_not_disturb: bool,
    pub telemetry: ShellTelemetry,
    pub auto_tiling: [bool; WORKSPACE_COUNT as usize],
    pub clipboard_history: Vec<String>,
    pub snap_picker_win: Option<WindowId>,
    pub snap_picker_anchor: Option<Rect>,
    /// Active hover-dwell timer over a window's Maximize Forge Capsule: `(wid, start_clock_ms, elapsed_tick_ms)`.
    pub max_hover_dwell: Option<(WindowId, u64, u64)>,
    pub snap_assist: Option<SnapAssistState>,
    pub top_snap_bar_active: bool,
    pub top_snap_bar_hover: Option<ExtendedSnapZone>,
    pub overview_drag: Option<OverviewDragState>,
    pub overview_hover_win: Option<WindowId>,
    pub notification_inbox: Vec<DesktopNotification>,
    pub window_snaps: Vec<(WindowId, ExtendedSnapZone)>,
    pub workspace_space_owners: [Option<(u32, String)>; WORKSPACE_COUNT as usize],
    pub brightness_dragging: bool,
    pub wifi_ssid: String,
    pub overlay_hover_key: Option<u32>,
    pub notif_scroll_offset: usize,
}

impl Default for ShellOverlayState {
    fn default() -> Self {
        Self {
            active_overlay: ShellOverlayKind::None,
            overlay_focus_idx: None,
            drawer_tab: QuickDrawerTab::Performance,
            drawer_progress: Tween::new(0),
            anim_clock_ms: 0,
            reduced_motion: false,
            perf_hud_enabled: false,
            do_not_disturb: false,
            telemetry: ShellTelemetry::default(),
            auto_tiling: [false; WORKSPACE_COUNT as usize],
            clipboard_history: Vec::new(),
            snap_picker_win: None,
            snap_picker_anchor: None,
            max_hover_dwell: None,
            snap_assist: None,
            top_snap_bar_active: false,
            top_snap_bar_hover: None,
            overview_drag: None,
            overview_hover_win: None,
            notification_inbox: Vec::new(),
            window_snaps: Vec::new(),
            workspace_space_owners: [const { None }; WORKSPACE_COUNT as usize],
            brightness_dragging: false,
            wifi_ssid: String::new(),
            overlay_hover_key: None,
            notif_scroll_offset: 0,
        }
    }
}

impl ShellOverlayState {
    pub fn record_clipboard(&mut self, text: &str) {
        let _ = self.record_clipboard_with_sensitivity(text, Sensitivity::Normal);
    }

    /// Records `text` in the floating clipboard history ring (`Super+V`) unless `sensitivity`
    /// is excluded (`Secret`/`ProtectedInput`) or `text` matches a marked secret heuristic.
    pub fn record_clipboard_with_sensitivity(
        &mut self,
        text: &str,
        sensitivity: Sensitivity,
    ) -> bool {
        if text.is_empty() || sensitivity.is_excluded_secret() || is_excluded_secret_text(text) {
            return false;
        }
        self.clipboard_history.retain(|s| s != text);
        self.clipboard_history.insert(0, String::from(text));
        self.clipboard_history.truncate(MAX_CLIPBOARD_HISTORY);
        true
    }

    /// Scrubs any secret-marked entries defensively and closes the clipboard overlay on lock.
    pub fn clear_clipboard_on_lock(&mut self) {
        let mut retained = Vec::with_capacity(self.clipboard_history.len());
        for mut item in self.clipboard_history.drain(..) {
            if is_excluded_secret_text(&item) {
                wipe_string_buffer(&mut item);
            } else {
                retained.push(item);
            }
        }
        self.clipboard_history = retained;
        if self.active_overlay == ShellOverlayKind::ClipboardHistory {
            self.active_overlay = ShellOverlayKind::None;
        }
    }

    pub fn record_notification(&mut self, note: DesktopNotification) {
        self.notification_inbox.insert(0, note);
        self.notification_inbox.truncate(MAX_INBOX_NOTIFICATIONS);
    }

    pub fn drawer_slide_q16(&self) -> i32 {
        self.drawer_progress.current_val.clamp(0, Q16_ONE)
    }
}

impl Desktop {
    /// Returns the currently active Aurora Forge M92 shell overlay.
    pub const fn active_overlay(&self) -> ShellOverlayKind {
        self.m92.active_overlay
    }

    /// Returns the active Quick Access Drawer tab.
    pub const fn drawer_tab(&self) -> QuickDrawerTab {
        self.m92.drawer_tab
    }

    /// Selects a tab inside the Quick Access Drawer and schedules a repaint.
    pub fn set_drawer_tab(&mut self, tab: QuickDrawerTab) {
        if self.m92.drawer_tab != tab {
            self.m92.drawer_tab = tab;
            self.m92.overlay_focus_idx = None;
            self.m92.overlay_hover_key = None;
            self.mark_full_dirty();
        }
    }

    /// Updates live system telemetry displayed by Control Center, Quick Access Drawer, and Perf HUD.
    pub fn set_shell_telemetry(&mut self, telemetry: ShellTelemetry) {
        if self.m92.telemetry != telemetry {
            let tray_wifi_changed = self.m92.telemetry.net_online != telemetry.net_online
                || self.m92.telemetry.wifi_connected != telemetry.wifi_connected;
            self.m92.telemetry = telemetry;
            if self.m92.perf_hud_enabled
                || matches!(
                    self.m92.active_overlay,
                    ShellOverlayKind::ControlCenter | ShellOverlayKind::QuickAccessDrawer
                )
            {
                self.mark_full_dirty();
            } else if tray_wifi_changed && let Some(bar) = self.top_bar_rect() {
                self.mark_clamped_dirty(bar);
            }
        }
    }

    /// Returns the latest live system telemetry snapshot.
    pub const fn shell_telemetry(&self) -> ShellTelemetry {
        self.m92.telemetry
    }

    /// Updates the connected Wi-Fi SSID label displayed in Quick Settings.
    pub fn set_wifi_ssid(&mut self, ssid: &str) {
        let trimmed: String = ssid
            .chars()
            .filter(|&c| !matches!(c, '\r' | '\n' | '\0'))
            .take(32)
            .collect();
        if self.m92.wifi_ssid != trimmed {
            self.m92.wifi_ssid = trimmed;
            if self.m92.active_overlay == ShellOverlayKind::ControlCenter {
                self.mark_full_dirty();
            }
        }
    }

    /// Returns the connected Wi-Fi SSID label tracked for Quick Settings.
    pub fn wifi_ssid(&self) -> &str {
        &self.m92.wifi_ssid
    }

    /// Returns whether the corner Mini Performance HUD pill is enabled.
    pub const fn perf_hud_enabled(&self) -> bool {
        self.m92.perf_hud_enabled
    }

    /// Toggles the corner Mini Performance HUD pill.
    pub fn set_perf_hud_enabled(&mut self, enabled: bool) {
        if self.m92.perf_hud_enabled != enabled {
            self.m92.perf_hud_enabled = enabled;
            self.mark_full_dirty();
        }
    }

    /// Returns whether Do Not Disturb (Focus Mode) is active.
    pub const fn do_not_disturb(&self) -> bool {
        self.m92.do_not_disturb
    }

    /// Toggles Do Not Disturb (Focus Mode), suppressing floating toasts while recording to inbox.
    pub fn set_do_not_disturb(&mut self, enabled: bool) {
        if self.m92.do_not_disturb != enabled {
            self.m92.do_not_disturb = enabled;
            self.mark_full_dirty();
        }
    }

    /// Returns whether per-workspace Auto-Tiling is enabled on the active workspace.
    pub const fn workspace_tiling_enabled(&self) -> bool {
        let ws = self.active_workspace as usize;
        if ws < WORKSPACE_COUNT as usize {
            self.m92.auto_tiling[ws]
        } else {
            false
        }
    }

    /// Returns the recent clipboard history entries (most recent first).
    pub fn clipboard_history(&self) -> &[String] {
        &self.m92.clipboard_history
    }

    /// Updates the desktop clipboard with an explicit [`Sensitivity`] classification.
    ///
    /// Excluded secrets (`Secret`/`ProtectedInput`) and marker-matched secrets remain
    /// ephemeral in the active clipboard buffer until lock and NEVER enter `clipboard_history`.
    pub fn record_clipboard_with_sensitivity(
        &mut self,
        text: &str,
        sensitivity: Sensitivity,
    ) -> bool {
        wipe_string_buffer(&mut self.clipboard);
        for ch in text.chars() {
            if self.clipboard.len() + ch.len_utf8() > MAX_CLIPBOARD_BYTES {
                break;
            }
            self.clipboard.push(ch);
        }
        self.m92
            .record_clipboard_with_sensitivity(&self.clipboard, sensitivity)
    }

    /// Wipes the active ephemeral desktop clipboard buffer and closes the clipboard overlay on lock.
    pub fn clear_clipboard_on_lock(&mut self) {
        let was_open = self.m92.active_overlay == ShellOverlayKind::ClipboardHistory;
        wipe_string_buffer(&mut self.clipboard);
        self.m92.clear_clipboard_on_lock();
        if was_open {
            self.mark_full_dirty();
        }
    }

    /// Wipes all user session state (active clipboard + entire clipboard history, notification
    /// inbox + active toasts, all M92 overlays, and all transient popups/menus) on logout/lock.
    pub fn wipe_session_state(&mut self) {
        wipe_string_buffer(&mut self.clipboard);
        for mut item in self.m92.clipboard_history.drain(..) {
            wipe_string_buffer(&mut item);
        }
        self.m92.notification_inbox.clear();
        self.m92.notif_scroll_offset = 0;
        self.notifications.clear();
        self.set_shell_overlay(ShellOverlayKind::None);
        self.m92.drawer_progress.current_val = 0;
        self.m92.drawer_progress.end_val = 0;
        self.m92.drawer_progress.active = false;
        self.m92.top_snap_bar_active = false;
        self.m92.top_snap_bar_hover = None;
        self.m92.snap_assist = None;
        self.m92.max_hover_dwell = None;
        self.m92.overview_drag = None;
        self.m92.overview_hover_win = None;
        self.context_menu = None;
        self.hovered_context_item = None;
        self.window_menu = None;
        self.hovered_window_menu_item = None;
        self.dock_menu = None;
        self.hovered_dock_menu_item = None;
        self.tray_popup = None;
        self.hovered_tray_popup_btn = None;
        self.key_repeat.cancel();
        self.alt_tab = None;
        self.snap_preview = None;
        self.mark_full_dirty();
    }

    /// Returns the retained notification inbox entries (most recent first).
    pub fn notification_inbox(&self) -> &[DesktopNotification] {
        &self.m92.notification_inbox
    }

    /// Opens or closes an Aurora Forge M92 shell overlay (with drawer slide animation).
    pub fn set_shell_overlay(&mut self, kind: ShellOverlayKind) {
        if self.m92.active_overlay == kind {
            return;
        }
        let had_transient = self.tray_popup.is_some()
            || self.context_menu.is_some()
            || self.window_menu.is_some()
            || self.dock_menu.is_some()
            || self.alt_tab.is_some()
            || self.m92.snap_assist.is_some();
        self.tray_popup = None;
        self.hovered_tray_popup_btn = None;
        self.key_repeat.cancel();
        self.context_menu = None;
        self.hovered_context_item = None;
        self.window_menu = None;
        self.hovered_window_menu_item = None;
        self.dock_menu = None;
        self.hovered_dock_menu_item = None;
        self.alt_tab = None;
        self.m92.max_hover_dwell = None;
        self.m92.snap_assist = None;
        self.m92.overview_drag = None;
        self.m92.overview_hover_win = None;
        let prev = self.m92.active_overlay;
        let prev_cc_visual = (prev == ShellOverlayKind::ControlCenter)
            .then(|| self.control_center_visual_rect())
            .flatten();
        self.m92.active_overlay = kind;
        self.m92.overlay_focus_idx = None;
        self.m92.overlay_hover_key = None;
        if kind == ShellOverlayKind::QuickAccessDrawer {
            let from = self.m92.drawer_slide_q16();
            let now = self.m92.anim_clock_ms;
            let rm = self.m92.reduced_motion;
            self.m92.drawer_progress.start(from, Q16_ONE, now, 180, rm);
        } else if prev == ShellOverlayKind::QuickAccessDrawer {
            let from = self.m92.drawer_slide_q16();
            let now = self.m92.anim_clock_ms;
            let rm = self.m92.reduced_motion;
            self.m92.drawer_progress.start(from, 0, now, 140, rm);
        }
        if kind == ShellOverlayKind::SnapLayoutsPicker && self.m92.snap_picker_win.is_none() {
            self.m92.snap_picker_win = self
                .windows
                .iter()
                .rev()
                .find(|w| w.visible && w.workspace == self.active_workspace)
                .map(|w| w.id);
        }
        if kind != ShellOverlayKind::SnapLayoutsPicker {
            self.m92.snap_picker_win = None;
            self.m92.snap_picker_anchor = None;
        }
        if kind == ShellOverlayKind::ControlCenter {
            let span = self.start_popover_spring(super::PopoverSpringKind::QuickSettings);
            if prev == ShellOverlayKind::None
                && !had_transient
                && self.full_renders > 0
                && let Some((from_r, to_r)) = span
            {
                self.mark_shadowed_dirty(
                    from_r.union(to_r),
                    crate::shadow::ShadowElevation::Floating,
                );
                self.mark_shell_bars_dirty();
                return;
            }
        } else if prev == ShellOverlayKind::ControlCenter {
            let _ = self.cancel_popover_spring(super::PopoverSpringKind::QuickSettings);
            if kind == ShellOverlayKind::None
                && !had_transient
                && self.full_renders > 0
                && let Some(r) = prev_cc_visual
            {
                self.mark_shadowed_dirty(r, crate::shadow::ShadowElevation::Floating);
                self.mark_shell_bars_dirty();
                return;
            }
        }
        self.mark_full_dirty();
    }

    /// Enables or disables reduced motion (instant transitions for overlays/drawers).
    pub fn set_reduced_motion(&mut self, reduced: bool) {
        self.m92.reduced_motion = reduced;
        if reduced {
            self.settle_all_spring_animations();
            if self.m92.drawer_progress.active {
                let target = self.m92.drawer_progress.end_val;
                self.m92.drawer_progress.current_val = target;
                self.m92.drawer_progress.active = false;
                self.mark_full_dirty();
            }
        }
    }

    /// Returns whether reduced motion is enabled for shell animations.
    pub const fn reduced_motion(&self) -> bool {
        self.m92.reduced_motion
    }

    /// Enables or disables per-workspace Auto-Tiling on the active workspace.
    pub fn set_workspace_tiling(&mut self, enabled: bool) {
        let ws = self.active_workspace as usize;
        if ws < WORKSPACE_COUNT as usize {
            self.m92.auto_tiling[ws] = enabled;
            if enabled {
                self.apply_workspace_tiling();
            }
            self.mark_full_dirty();
        }
    }

    /// Toggles `kind`: closes it if already active, otherwise opens it.
    pub fn toggle_shell_overlay(&mut self, kind: ShellOverlayKind) {
        if self.m92.active_overlay == kind {
            self.set_shell_overlay(ShellOverlayKind::None);
        } else {
            self.set_shell_overlay(kind);
        }
    }

    /// Clears all notifications from both the Quick Access Drawer inbox and active toasts.
    pub fn clear_notification_inbox(&mut self) {
        let changed = !self.m92.notification_inbox.is_empty() || !self.notifications.is_empty();
        self.m92.notification_inbox.clear();
        self.m92.notif_scroll_offset = 0;
        self.notifications.clear();
        if changed {
            self.mark_full_dirty();
        }
    }

    /// Dismisses any open context/window/dock/tray menu or M92 shell overlay before window switching.
    pub(super) fn dismiss_transient_overlays_for_switch(&mut self) {
        if let Some(menu) = self.context_menu.take() {
            self.hovered_context_item = None;
            self.mark_shadowed_dirty(menu.rect, crate::shadow::ShadowElevation::Floating);
        }
        let _ = self.dismiss_window_menu();
        let _ = self.dismiss_dock_menu();
        let _ = self.dismiss_tray_popup();
        if self.m92.active_overlay != ShellOverlayKind::None {
            self.set_shell_overlay(ShellOverlayKind::None);
        }
        if self.m92.snap_assist.take().is_some() {
            self.mark_full_dirty();
        }
    }

    /// Handles M92 keyboard shortcuts (`Super+Q`, `Super+Z`, `Super+T`, `Super+V`, `Super+Tab`,
    /// and `Escape` dismissal for active overlays or Snap Assist).
    pub(super) fn handle_m92_key(&mut self, kind: KeyKind) -> bool {
        if kind == KeyKind::Escape {
            if self.m92.active_overlay != ShellOverlayKind::None {
                self.set_shell_overlay(ShellOverlayKind::None);
                return true;
            }
            if self.m92.snap_assist.take().is_some() {
                self.mark_full_dirty();
                return true;
            }
            return false;
        }
        if self.modifiers.meta && !self.modifiers.ctrl && !self.modifiers.alt {
            match kind {
                KeyKind::Char('q' | 'Q') => {
                    self.toggle_shell_overlay(ShellOverlayKind::QuickAccessDrawer);
                    return true;
                }
                KeyKind::Char('z' | 'Z') => {
                    self.toggle_shell_overlay(ShellOverlayKind::SnapLayoutsPicker);
                    return true;
                }
                KeyKind::Char('t' | 'T') => {
                    self.toggle_workspace_tiling();
                    return true;
                }
                KeyKind::Char('v' | 'V') => {
                    self.toggle_shell_overlay(ShellOverlayKind::ClipboardHistory);
                    return true;
                }
                KeyKind::Tab => {
                    self.toggle_shell_overlay(ShellOverlayKind::MissionControl);
                    return true;
                }
                _ => {}
            }
        }
        false
    }

    /// Handles a left-button press strictly inside an active floating M92 popover (before bars).
    pub(super) fn handle_m92_popover_inner_click(
        &mut self,
        px: i32,
        py: i32,
        outcomes: &mut Vec<DesktopOutcome>,
    ) -> bool {
        match self.m92.active_overlay {
            ShellOverlayKind::ControlCenter
                if self
                    .control_center_rect()
                    .is_some_and(|r| r.contains_point(px, py)) =>
            {
                self.handle_control_center_click(px, py, outcomes)
            }
            ShellOverlayKind::QuickAccessDrawer
                if self
                    .quick_drawer_rect()
                    .is_some_and(|r| r.contains_point(px, py)) =>
            {
                self.handle_quick_drawer_click(px, py, outcomes)
            }
            ShellOverlayKind::SnapLayoutsPicker
                if self
                    .snap_picker_rect()
                    .is_some_and(|r| r.contains_point(px, py)) =>
            {
                self.handle_snap_picker_click(px, py, outcomes)
            }
            ShellOverlayKind::ClipboardHistory
                if self
                    .clipboard_popup_rect()
                    .is_some_and(|r| r.contains_point(px, py)) =>
            {
                self.handle_clipboard_click(px, py)
            }
            _ => false,
        }
    }

    /// Handles a left-button press for Mission Control or outside-popover dismissal (after top bar).
    pub(super) fn handle_m92_pointer_down(
        &mut self,
        px: i32,
        py: i32,
        outcomes: &mut Vec<DesktopOutcome>,
    ) -> bool {
        match self.m92.active_overlay {
            ShellOverlayKind::MissionControl => self.handle_mission_control_down(px, py, outcomes),
            ShellOverlayKind::ControlCenter
            | ShellOverlayKind::QuickAccessDrawer
            | ShellOverlayKind::SnapLayoutsPicker
            | ShellOverlayKind::ClipboardHistory => {
                self.set_shell_overlay(ShellOverlayKind::None);
                true
            }
            ShellOverlayKind::None => self.handle_snap_assist_click(px, py, outcomes),
        }
    }

    fn overlay_hover_key_at(&self, px: i32, py: i32) -> Option<u32> {
        match self.m92.active_overlay {
            ShellOverlayKind::ControlCenter => {
                for (idx, &id) in super::control_center::CONTROL_CENTER_FOCUS_IDS
                    .iter()
                    .enumerate()
                {
                    if self
                        .control_center_item_rect(id)
                        .is_some_and(|r| r.contains_point(px, py))
                    {
                        return Some(idx as u32);
                    }
                }
                None
            }
            ShellOverlayKind::QuickAccessDrawer => {
                for tab in [
                    QuickDrawerTab::Performance,
                    QuickDrawerTab::AiCow,
                    QuickDrawerTab::Notifications,
                    QuickDrawerTab::Focus,
                ] {
                    if self
                        .quick_drawer_tab_rect(tab)
                        .is_some_and(|r| r.contains_point(px, py))
                    {
                        return Some(tab as u32);
                    }
                }
                let items: &[&str] = match self.m92.drawer_tab {
                    QuickDrawerTab::Performance => &[
                        "power_powersave",
                        "power_balanced",
                        "power_performance",
                        "perf_hud",
                    ],
                    QuickDrawerTab::AiCow => &["cow_snapshot", "approvals", "copilot"],
                    QuickDrawerTab::Notifications => &["clear_all"],
                    QuickDrawerTab::Focus => &[
                        "dnd",
                        "focus_ring",
                        "reduced_motion",
                        "vol_mute",
                        "vol_slider",
                    ],
                };
                for (idx, &id) in items.iter().enumerate() {
                    if self
                        .quick_drawer_item_rect(id)
                        .is_some_and(|r| r.contains_point(px, py))
                    {
                        return Some(10 + idx as u32);
                    }
                }
                None
            }
            ShellOverlayKind::SnapLayoutsPicker => {
                self.snap_picker_zone_at(px, py).map(|z| z as u32)
            }
            ShellOverlayKind::ClipboardHistory => {
                let count = self.m92.clipboard_history.len().min(MAX_CLIPBOARD_HISTORY);
                for idx in 0..count {
                    if self
                        .clipboard_entry_rect(idx)
                        .is_some_and(|r| r.contains_point(px, py))
                    {
                        return Some(idx as u32);
                    }
                }
                None
            }
            ShellOverlayKind::None => self.snap_assist_candidate_at(px, py),
            ShellOverlayKind::MissionControl => None,
        }
    }

    /// Handles pointer motion hover/drag repainting for active M92 overlays.
    /// Only invalidates the overlay region when the hovered control actually changes.
    pub(super) fn handle_m92_pointer_move(&mut self, px: i32, py: i32) -> bool {
        if self.m92.active_overlay == ShellOverlayKind::MissionControl {
            return self.handle_mission_control_move(px, py);
        }
        let next_key = self.overlay_hover_key_at(px, py);
        if next_key == self.m92.overlay_hover_key {
            return false;
        }
        self.m92.overlay_hover_key = next_key;
        let dirty_rect = match self.m92.active_overlay {
            ShellOverlayKind::ControlCenter => self.control_center_visual_rect(),
            ShellOverlayKind::QuickAccessDrawer => self.quick_drawer_rect(),
            ShellOverlayKind::SnapLayoutsPicker => self.snap_picker_rect(),
            ShellOverlayKind::ClipboardHistory => self.clipboard_popup_rect(),
            ShellOverlayKind::None => self.snap_assist_rect(),
            ShellOverlayKind::MissionControl => None,
        };
        if let Some(r) = dirty_rect {
            self.mark_shadowed_dirty(r, crate::shadow::ShadowElevation::Floating);
        }
        false
    }

    /// Toggles per-workspace Auto-Tiling on the active workspace and returns the new state.
    pub fn toggle_workspace_tiling(&mut self) -> bool {
        let next = !self.workspace_tiling_enabled();
        self.set_workspace_tiling(next);
        next
    }

    /// Opens the Snap Layouts Picker anchored to `wid`'s Maximize Forge Capsule if still valid.
    pub(super) fn trigger_snap_dwell_if_ready(&mut self, wid: WindowId) -> bool {
        if self.m92.active_overlay != ShellOverlayKind::None || self.drag.is_some() {
            self.m92.max_hover_dwell = None;
            return false;
        }
        let Some((bounds, flags)) = self
            .window(wid)
            .filter(|w| w.visible && w.workspace == self.active_workspace)
            .map(|w| (w.bounds, w.flags))
        else {
            self.m92.max_hover_dwell = None;
            return false;
        };
        let scale = self.chrome_scale_pct();
        let side = self.shell_config.controls_side;
        let anchor = super::chrome_csd::window_button_rects(bounds, flags, side, scale)
            .into_iter()
            .find(|&(b, _)| b == super::ChromeButton::Maximize)
            .map(|(_, r)| r);
        self.m92.max_hover_dwell = None;
        self.open_snap_picker(wid, anchor);
        true
    }

    /// Returns whether any shell overlay animation (e.g., Quick Access Drawer slide,
    /// trusted system prompt arming countdown, Maximize hover-dwell, or OSD timer) is active.
    pub const fn has_active_animations(&self) -> bool {
        self.m92.drawer_progress.active
            || self.trusted_prompt_needs_arming_tick()
            || self.m92.max_hover_dwell.is_some()
            || self.osd.is_some()
            || self.springs.has_active()
    }

    /// Advances M92 shell overlay animations (e.g. Quick Access Drawer slide, 350 ms Snap hover
    /// dwell, OSD auto-dismiss, dirty-rect-union spring transitions, and hung-app grace timers)
    /// without advancing the trusted prompt clock.
    pub fn tick_m92_animations(&mut self, dt_ms: u32) -> bool {
        let step = u64::from(dt_ms.max(1));
        self.m92.anim_clock_ms = self.m92.anim_clock_ms.saturating_add(step);
        let mut dirty = false;
        if let Some((wid, start_ms, acc)) = self.m92.max_hover_dwell {
            let next_acc = acc.saturating_add(step);
            if next_acc >= SNAP_HOVER_DWELL_MS {
                dirty |= self.trigger_snap_dwell_if_ready(wid);
            } else {
                self.m92.max_hover_dwell = Some((wid, start_ms, next_acc));
            }
        }
        if self.tick_osd_dt(dt_ms) {
            dirty = true;
        }
        if self.tick_spring_animations(dt_ms) {
            dirty = true;
        }
        if self.tick_hung_app_dt(dt_ms) {
            dirty = true;
        }
        if self.m92.drawer_progress.active {
            let now = self.m92.anim_clock_ms;
            if self.m92.drawer_progress.step(now) {
                self.mark_full_dirty();
                dirty = true;
            }
        }
        dirty
    }

    /// Advances active shell animations and trusted prompt arming clock by `dt_ms` milliseconds,
    /// returning `true` if a frame repaint is needed.
    pub fn tick_animations(&mut self, dt_ms: u32) -> bool {
        let prompt_dirty = self.tick_trusted_prompt(dt_ms);
        let drawer_dirty = self.tick_m92_animations(dt_ms);
        prompt_dirty || drawer_dirty
    }
}
