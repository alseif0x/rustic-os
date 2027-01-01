// SPDX-License-Identifier: Apache-2.0
//! M84/M91/M92 extended compositor IPC opcodes (`25..=35`), types, and VMO binary decoders
//! (must stay in lockstep with `apps/compositor/src/wire/ext.rs`).

use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::RBusError;

use super::{Reader, UiCallError};

/// M84 extended compositor opcodes (`25..=31`).
pub const UI_OP_A11Y_STATUS: u64 = 25;
pub const UI_OP_A11Y_CONFIG: u64 = 26;
pub const UI_OP_A11Y_LOG: u64 = 27;
pub const UI_OP_FOCUS_CYCLE: u64 = 28;
pub const UI_OP_MONITORS: u64 = 29;
pub const UI_OP_SET_SCALE: u64 = 30;
pub const UI_OP_PRESENT_SURFACE_ZC: u64 = 31;
/// M91 extended shell configuration opcodes (`32..=33`).
pub const UI_OP_SET_SHELL_CONFIG: u64 = 32;
pub const UI_OP_GET_SHELL_CONFIG: u64 = 33;
/// M92 live shell telemetry and overlay/tiling control opcodes (`34..=35`).
pub const UI_OP_SET_TELEMETRY: u64 = 34;
pub const UI_OP_SHELL_CONTROL: u64 = 35;
/// M102 full-resolution 1:1 dirty-tile surface presentation opcode (lockstep with `apps/compositor/src/wire/ext.rs`).
pub const UI_OP_PRESENT_SURFACE_RECT: u64 = 39;
/// Desktop v6 live Wi-Fi SSID label update opcode (lockstep with `apps/compositor/src/wire/ext.rs`).
pub const UI_OP_SET_WIFI_SSID: u64 = 40;
pub const MAX_WIFI_SSID_BYTES: usize = 64;

/// Flag bits packed into word 3 of `UI_OP_PRESENT_SURFACE_RECT` (opcode 39).
pub const PRESENT_RECT_FLAG_IS_ADMIN: u64 = 1 << 0;
pub const PRESENT_RECT_FLAG_RESET: u64 = 1 << 1;
pub const PRESENT_RECT_FLAG_COMMIT: u64 = 1 << 2;

/// Packs `(is_admin, reset, commit)` into word 3 of `UI_OP_PRESENT_SURFACE_RECT`.
pub const fn pack_present_rect_flags(is_admin: bool, reset: bool, commit: bool) -> u64 {
    (is_admin as u64) | ((reset as u64) << 1) | ((commit as u64) << 2)
}

/// Sub-opcodes in word 1 of `UI_OP_SHELL_CONTROL` (opcode 35).
pub const SHELL_CTRL_QUERY: u64 = 0;
pub const SHELL_CTRL_SET_OVERLAY: u64 = 1;
pub const SHELL_CTRL_SET_TILING: u64 = 2;
pub const SHELL_CTRL_SET_PERF_HUD: u64 = 3;
pub const SHELL_CTRL_SET_DND: u64 = 4;
pub const SHELL_CTRL_SET_REDUCED_MOTION: u64 = 5;
pub const SHELL_CTRL_SET_BRIGHTNESS: u64 = 6;
pub const SHELL_CTRL_WIPE_SESSION: u64 = 7;
pub const SHELL_CTRL_QUERY_PERF: u64 = 8;

/// Live compositor frame performance telemetry decoded from `SHELL_CTRL_QUERY_PERF` (`sub_op = 8`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UiPerfStats {
    pub avg_frame_us: u32,
    pub last_frame_us: u32,
    pub frames_rendered: u32,
    pub last_dirty_pct: u8,
    pub simd_level: u8,
}

impl UiPerfStats {
    /// Unpacks compositor `(word[1], word[2])` from `UI_OP_SHELL_CONTROL(SHELL_CTRL_QUERY_PERF, 0, 0)`.
    pub const fn unpack(word1: u64, word2: u64) -> Self {
        Self {
            avg_frame_us: (word1 & 0xFFFF_FFFF) as u32,
            last_frame_us: ((word1 >> 32) & 0xFFFF_FFFF) as u32,
            frames_rendered: (word2 & 0xFFFF_FFFF) as u32,
            last_dirty_pct: ((word2 >> 32) & 0xFF) as u8,
            simd_level: ((word2 >> 40) & 0xFF) as u8,
        }
    }

    /// Maps `simd_level` wire code (`0=scalar, 1=sse2, 2=avx2`) to a stable string label.
    pub const fn simd_str(self) -> &'static str {
        match self.simd_level {
            1 => "sse2",
            2 => "avx2",
            _ => "scalar",
        }
    }
}

/// Flag bits packed into word 1 of `UI_OP_SHELL_CONTROL` replies.
pub const SHELL_STATE_FLAG_TILING: u64 = 1 << 16;
pub const SHELL_STATE_FLAG_PERF_HUD: u64 = 1 << 17;
pub const SHELL_STATE_FLAG_DND: u64 = 1 << 18;
pub const SHELL_STATE_FLAG_REDUCED_MOTION: u64 = 1 << 19;

pub const SHELL_OVERLAY_MAX: u8 = 5;
pub const SHELL_DRAWER_TAB_MAX: u8 = 3;

/// Partial-update bitmask flags in `bits 48..56` of `UI_OP_SET_SHELL_CONFIG` word 1.
pub const SHELL_CFG_MASK_ACCENT: u8 = 1 << 0;
pub const SHELL_CFG_MASK_WALLPAPER: u8 = 1 << 1;
pub const SHELL_CFG_MASK_LAYOUT: u8 = 1 << 2;
pub const SHELL_CFG_MASK_TOPBAR: u8 = 1 << 3;
pub const SHELL_CFG_MASK_CONTROLS: u8 = 1 << 4;
pub const SHELL_CFG_MASK_THEME: u8 = 1 << 5;
pub const SHELL_CFG_MASK_THEME_PACK: u8 = 1 << 6;
pub const SHELL_CFG_MASK_ALL: u8 = 0x7F;

pub const SHELL_CFG_ACCENT_MAX: u8 = 4;
pub const SHELL_CFG_WALLPAPER_MAX: u8 = 3;
pub const SHELL_CFG_LAYOUT_MAX: u8 = 1;
pub const SHELL_CFG_TOPBAR_MAX: u8 = 2;
pub const SHELL_CFG_CONTROLS_MAX: u8 = 1;
pub const SHELL_CFG_THEME_MAX: u8 = 2;
pub const SHELL_CFG_THEME_PACK_MAX: u8 = 4;

/// Flag bits packed into word 1 of `UI_OP_A11Y_STATUS` / `UI_OP_A11Y_CONFIG` replies.
pub const A11Y_FLAG_HIGH_CONTRAST: u64 = 1 << 0;
pub const A11Y_FLAG_SCREEN_READER: u64 = 1 << 1;
pub const A11Y_FLAG_FOCUS_RING: u64 = 1 << 2;

/// Flag bits packed into each encoded [`UiMonitorDesc`] record.
pub const MONITOR_FLAG_PRIMARY: u8 = 1 << 0;
pub const MONITOR_FLAG_ACTIVE: u8 = 1 << 1;

const MAX_SR_ENTRIES: usize = 64;
const MAX_SR_FIELD_BYTES: usize = 256;
const MAX_SR_ANNOUNCE_BYTES: usize = 512;
const MAX_MONITORS: usize = 16;
const MAX_MONITOR_NAME_BYTES: usize = 64;

/// Accessibility, HiDPI scale, zero-copy present, and monitor count telemetry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UiA11yStatus {
    pub high_contrast: bool,
    pub screen_reader: bool,
    pub focus_ring: bool,
    pub magnifier_pct: u16,
    pub scale_pct: u16,
    pub log_count: u64,
    pub zero_copy_presents: u64,
    pub monitor_count: u64,
}

impl Default for UiA11yStatus {
    fn default() -> Self {
        Self {
            high_contrast: false,
            screen_reader: false,
            focus_ring: true,
            magnifier_pct: 100,
            scale_pct: 100,
            log_count: 0,
            zero_copy_presents: 0,
            monitor_count: 1,
        }
    }
}

/// One decoded screen-reader announcement entry from `UI_OP_A11Y_LOG`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiA11yEntry {
    pub seq: u64,
    pub window_id: u32,
    pub node_id: u32,
    pub role: String,
    pub name: String,
    pub text: String,
    pub value: String,
    pub announcement: String,
}

/// One decoded physical or virtual display scanout from `UI_OP_MONITORS`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiMonitorDesc {
    pub id: u32,
    pub name: String,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub scale_pct: u16,
    pub primary: bool,
    pub active: bool,
}

/// Result returned by `UI_OP_FOCUS_CYCLE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiFocusResult {
    pub has_node: bool,
    pub node_id: u32,
    pub announcement: String,
    pub blits: u64,
}

/// M91/v6 desktop shell appearance, curated theme pack, and layout configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UiShellConfig {
    pub accent: u8,
    pub wallpaper: u8,
    pub layout_mode: u8,
    pub top_bar_mode: u8,
    pub controls_side: u8,
    pub theme_pack: u8,
}

impl Default for UiShellConfig {
    /// Matches the compositor's factory `ShellConfig` (azure accent, fjord wallpaper, obsidian pack).
    fn default() -> Self {
        Self {
            accent: 1,
            wallpaper: 1,
            layout_mode: 0,
            top_bar_mode: 0,
            controls_side: 0,
            theme_pack: 0,
        }
    }
}

/// Packs M91/v6 shell configuration fields, optional theme/theme-pack byte (`bits 40..48`),
/// and partial `update_mask` (`bits 48..56`) bit-for-bit with `apps/compositor/src/wire/ext.rs`.
pub const fn pack_shell_config_patch(
    accent: u8,
    wallpaper: u8,
    layout_mode: u8,
    top_bar_mode: u8,
    controls_side: u8,
    theme_opt: u8,
    update_mask: u8,
) -> u64 {
    (accent as u64)
        | ((wallpaper as u64) << 8)
        | ((layout_mode as u64) << 16)
        | ((top_bar_mode as u64) << 24)
        | ((controls_side as u64) << 32)
        | ((theme_opt as u64) << 40)
        | ((update_mask as u64) << 48)
}

impl UiShellConfig {
    /// Packs all six persisted shell configuration fields into `bits 0..48`.
    pub const fn pack(self) -> u64 {
        pack_shell_config_patch(
            self.accent,
            self.wallpaper,
            self.layout_mode,
            self.top_bar_mode,
            self.controls_side,
            self.theme_pack,
            0,
        )
    }

    /// Packs fields with an explicit `theme_opt` (or `theme_pack`) and partial `update_mask` (`bits 48..56`).
    pub const fn pack_patch(self, theme_opt: u8, update_mask: u8) -> u64 {
        pack_shell_config_patch(
            self.accent,
            self.wallpaper,
            self.layout_mode,
            self.top_bar_mode,
            self.controls_side,
            theme_opt,
            update_mask,
        )
    }

    /// Unpacks and validates a packed `u64` word returned by `UI_OP_GET_SHELL_CONFIG`
    /// or `UI_OP_SET_SHELL_CONFIG`.
    pub fn unpack(packed: u64) -> Result<Self, UiCallError> {
        let accent = (packed & 0xFF) as u8;
        let wallpaper = ((packed >> 8) & 0xFF) as u8;
        let layout_mode = ((packed >> 16) & 0xFF) as u8;
        let top_bar_mode = ((packed >> 24) & 0xFF) as u8;
        let controls_side = ((packed >> 32) & 0xFF) as u8;
        let lane5 = ((packed >> 40) & 0xFF) as u8;
        let mask = ((packed >> 48) & 0xFF) as u8;
        let reserved = ((packed >> 56) & 0xFF) as u8;
        let has_theme = (mask & SHELL_CFG_MASK_THEME) != 0;
        let has_pack = (mask & SHELL_CFG_MASK_THEME_PACK) != 0;
        let lane5_ok = if has_theme && has_pack {
            false
        } else if has_theme {
            lane5 <= SHELL_CFG_THEME_MAX
        } else {
            lane5 <= SHELL_CFG_THEME_PACK_MAX
        };
        if reserved != 0
            || (mask & !SHELL_CFG_MASK_ALL) != 0
            || accent > SHELL_CFG_ACCENT_MAX
            || wallpaper > SHELL_CFG_WALLPAPER_MAX
            || layout_mode > SHELL_CFG_LAYOUT_MAX
            || top_bar_mode > SHELL_CFG_TOPBAR_MAX
            || controls_side > SHELL_CFG_CONTROLS_MAX
            || !lane5_ok
        {
            return Err(UiCallError::new(RBusError::Io, "ipc_protocol"));
        }
        Ok(Self {
            accent,
            wallpaper,
            layout_mode,
            top_bar_mode,
            controls_side,
            theme_pack: if has_theme {
                if lane5 == 2 { 1 } else { 0 }
            } else {
                lane5
            },
        })
    }

    /// Applies a masked `UI_OP_SET_SHELL_CONFIG` patch onto `self` without clobbering unmasked fields.
    pub fn apply_patch(self, packed: u64) -> Result<Self, UiCallError> {
        let patch = Self::unpack(packed)
            .map_err(|_| UiCallError::new(RBusError::Invalid, "invalid_shell_config"))?;
        let mask = ((packed >> 48) & 0xFF) as u8;
        let lane5 = ((packed >> 40) & 0xFF) as u8;
        let theme_pack = if (mask & SHELL_CFG_MASK_THEME_PACK) != 0 {
            lane5
        } else if (mask & SHELL_CFG_MASK_THEME) != 0 {
            match lane5 {
                1 => {
                    if self.theme_pack == 1 {
                        0
                    } else {
                        self.theme_pack
                    }
                }
                2 => 1,
                _ => self.theme_pack,
            }
        } else {
            self.theme_pack
        };
        Ok(Self {
            accent: if (mask & SHELL_CFG_MASK_ACCENT) != 0 {
                patch.accent
            } else {
                self.accent
            },
            wallpaper: if (mask & SHELL_CFG_MASK_WALLPAPER) != 0 {
                patch.wallpaper
            } else {
                self.wallpaper
            },
            layout_mode: if (mask & SHELL_CFG_MASK_LAYOUT) != 0 {
                patch.layout_mode
            } else {
                self.layout_mode
            },
            top_bar_mode: if (mask & SHELL_CFG_MASK_TOPBAR) != 0 {
                patch.top_bar_mode
            } else {
                self.top_bar_mode
            },
            controls_side: if (mask & SHELL_CFG_MASK_CONTROLS) != 0 {
                patch.controls_side
            } else {
                self.controls_side
            },
            theme_pack,
        })
    }

    pub const fn theme_pack_str(self) -> &'static str {
        match self.theme_pack {
            0 => "obsidian",
            1 => "alabaster",
            2 => "tokyo-night",
            3 => "catppuccin",
            4 => "nord",
            _ => "obsidian",
        }
    }

    pub const fn accent_str(self) -> &'static str {
        match self.accent {
            0 => "ember",
            1 => "azure",
            2 => "emerald",
            3 => "amethyst",
            4 => "graphite",
            _ => "azure",
        }
    }

    pub const fn wallpaper_str(self) -> &'static str {
        match self.wallpaper {
            0 => "ember",
            1 => "fjord",
            2 => "alabaster",
            3 => "carbon",
            _ => "fjord",
        }
    }

    pub const fn layout_str(self) -> &'static str {
        match self.layout_mode {
            0 => "dock",
            1 => "taskbar",
            _ => "dock",
        }
    }

    pub const fn topbar_str(self) -> &'static str {
        match self.top_bar_mode {
            0 => "adaptive",
            1 => "docked",
            2 => "floating",
            _ => "adaptive",
        }
    }

    pub const fn controls_str(self) -> &'static str {
        match self.controls_side {
            0 => "right",
            1 => "left",
            _ => "right",
        }
    }
}

pub fn parse_shell_accent(raw: &str) -> Option<u8> {
    if raw.eq_ignore_ascii_case("ember") {
        Some(0)
    } else if raw.eq_ignore_ascii_case("azure") {
        Some(1)
    } else if raw.eq_ignore_ascii_case("emerald") {
        Some(2)
    } else if raw.eq_ignore_ascii_case("amethyst") {
        Some(3)
    } else if raw.eq_ignore_ascii_case("graphite") {
        Some(4)
    } else {
        None
    }
}

pub fn parse_shell_wallpaper(raw: &str) -> Option<u8> {
    if raw.eq_ignore_ascii_case("ember") {
        Some(0)
    } else if raw.eq_ignore_ascii_case("fjord") {
        Some(1)
    } else if raw.eq_ignore_ascii_case("alabaster") {
        Some(2)
    } else if raw.eq_ignore_ascii_case("carbon") {
        Some(3)
    } else {
        None
    }
}

pub fn parse_shell_layout(raw: &str) -> Option<u8> {
    if raw.eq_ignore_ascii_case("dock") {
        Some(0)
    } else if raw.eq_ignore_ascii_case("taskbar") {
        Some(1)
    } else {
        None
    }
}

pub fn parse_shell_topbar(raw: &str) -> Option<u8> {
    if raw.eq_ignore_ascii_case("adaptive") {
        Some(0)
    } else if raw.eq_ignore_ascii_case("docked") {
        Some(1)
    } else if raw.eq_ignore_ascii_case("floating") {
        Some(2)
    } else {
        None
    }
}

pub fn parse_shell_controls(raw: &str) -> Option<u8> {
    if raw.eq_ignore_ascii_case("right") {
        Some(0)
    } else if raw.eq_ignore_ascii_case("left") {
        Some(1)
    } else {
        None
    }
}

pub fn parse_shell_theme_opt(raw: &str) -> Option<u8> {
    if raw.eq_ignore_ascii_case("dark") {
        Some(1)
    } else if raw.eq_ignore_ascii_case("light") {
        Some(2)
    } else {
        None
    }
}

pub fn parse_shell_theme_pack(raw: &str) -> Option<u8> {
    if raw.eq_ignore_ascii_case("obsidian") {
        Some(0)
    } else if raw.eq_ignore_ascii_case("alabaster") {
        Some(1)
    } else if raw.eq_ignore_ascii_case("tokyo-night")
        || raw.eq_ignore_ascii_case("tokyo_night")
        || raw.eq_ignore_ascii_case("tokyonight")
    {
        Some(2)
    } else if raw.eq_ignore_ascii_case("catppuccin")
        || raw.eq_ignore_ascii_case("catppuccin-mocha")
        || raw.eq_ignore_ascii_case("catppuccin_mocha")
    {
        Some(3)
    } else if raw.eq_ignore_ascii_case("nord") {
        Some(4)
    } else {
        None
    }
}

/// M92 live system telemetry wire struct (bit-for-bit lockstep with `rustic_ui::ShellTelemetry`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UiShellTelemetry {
    pub cpu_pct: u8,
    pub ram_pct: u8,
    pub pending_approvals: u8,
    pub fps: u8,
    pub power_profile: u8,
    pub ssh_active: bool,
    pub cow_healthy: bool,
    pub net_online: bool,
    pub bt_enabled: bool,
    pub wifi_connected: bool,
    pub wifi_rssi: i8,
}

impl Default for UiShellTelemetry {
    fn default() -> Self {
        Self {
            cpu_pct: 12,
            ram_pct: 28,
            pending_approvals: 0,
            fps: 60,
            power_profile: 1,
            ssh_active: false,
            cow_healthy: true,
            net_online: true,
            bt_enabled: false,
            wifi_connected: false,
            wifi_rssi: 0,
        }
    }
}

impl UiShellTelemetry {
    /// Packs telemetry into a single `u64` wire word with bit 63 valid marker.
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
        let prof = (if self.power_profile > 2 {
            1
        } else {
            self.power_profile
        }) as u64;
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

    /// Unpacks and validates a packed telemetry wire word.
    pub fn unpack_u64(word: u64) -> Result<Self, UiCallError> {
        let valid = (word & (1u64 << 63)) != 0;
        let cpu_pct = (word & 0xFF) as u8;
        let ram_pct = ((word >> 8) & 0xFF) as u8;
        let pending_approvals = ((word >> 16) & 0xFF) as u8;
        let fps = ((word >> 24) & 0xFF) as u8;
        let flags = (word >> 32) & 0xFF;
        let power_profile = (flags & 0x3) as u8;
        let rssi_abs = ((word >> 40) & 0xFF) as u8;
        let reserved = word & 0x7FFF_0080_0000_0000;
        if !valid
            || cpu_pct > 100
            || ram_pct > 100
            || power_profile > 2
            || rssi_abs > 127
            || reserved != 0
        {
            return Err(UiCallError::new(RBusError::Invalid, "invalid_telemetry"));
        }
        let wifi_rssi = if rssi_abs == 0 {
            0i8
        } else {
            -(rssi_abs as i8)
        };
        Ok(Self {
            cpu_pct,
            ram_pct,
            pending_approvals,
            fps,
            power_profile,
            ssh_active: (flags & (1 << 2)) != 0,
            cow_healthy: (flags & (1 << 3)) != 0,
            net_online: (flags & (1 << 4)) != 0,
            bt_enabled: (flags & (1 << 5)) != 0,
            wifi_connected: (flags & (1 << 6)) != 0,
            wifi_rssi,
        })
    }

    pub const fn power_profile_str(self) -> &'static str {
        match self.power_profile {
            0 => "powersave",
            2 => "performance",
            _ => "balanced",
        }
    }
}

/// M92 active shell overlay, Quick Access Drawer tab, auto-tiling, and toggle flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UiShellState {
    pub overlay: u8,
    pub drawer_tab: u8,
    pub tiling: bool,
    pub perf_hud: bool,
    pub dnd: bool,
    pub reduced_motion: bool,
}

impl UiShellState {
    pub const fn pack(self) -> u64 {
        (self.overlay as u64)
            | ((self.drawer_tab as u64) << 8)
            | ((self.tiling as u64) << 16)
            | ((self.perf_hud as u64) << 17)
            | ((self.dnd as u64) << 18)
            | ((self.reduced_motion as u64) << 19)
    }

    pub fn unpack(packed: u64) -> Result<Self, UiCallError> {
        let overlay = (packed & 0xFF) as u8;
        let drawer_tab = ((packed >> 8) & 0xFF) as u8;
        if overlay > SHELL_OVERLAY_MAX
            || drawer_tab > SHELL_DRAWER_TAB_MAX
            || (packed & !0x000F_FFFF) != 0
        {
            return Err(UiCallError::new(RBusError::Io, "ipc_protocol"));
        }
        Ok(Self {
            overlay,
            drawer_tab,
            tiling: (packed & SHELL_STATE_FLAG_TILING) != 0,
            perf_hud: (packed & SHELL_STATE_FLAG_PERF_HUD) != 0,
            dnd: (packed & SHELL_STATE_FLAG_DND) != 0,
            reduced_motion: (packed & SHELL_STATE_FLAG_REDUCED_MOTION) != 0,
        })
    }

    /// Applies one `UI_OP_SHELL_CONTROL` sub-operation in-memory (used by host test mocks).
    pub fn apply_control(mut self, sub_op: u64, arg1: u64, arg2: u64) -> Result<Self, UiCallError> {
        match sub_op {
            SHELL_CTRL_QUERY if arg1 == 0 && arg2 == 0 => Ok(self),
            SHELL_CTRL_SET_OVERLAY if arg1 <= u64::from(SHELL_OVERLAY_MAX) && arg2 <= 4 => {
                self.overlay = arg1 as u8;
                if arg2 >= 1 {
                    self.drawer_tab = (arg2 - 1) as u8;
                }
                Ok(self)
            }
            SHELL_CTRL_SET_TILING if arg2 == 0 => match arg1 {
                0 => {
                    self.tiling = false;
                    Ok(self)
                }
                1 => {
                    self.tiling = true;
                    Ok(self)
                }
                2 => {
                    self.tiling = !self.tiling;
                    Ok(self)
                }
                _ => Err(UiCallError::new(RBusError::Invalid, "invalid_tiling_mode")),
            },
            SHELL_CTRL_SET_PERF_HUD if arg1 <= 1 && arg2 == 0 => {
                self.perf_hud = arg1 == 1;
                Ok(self)
            }
            SHELL_CTRL_SET_DND if arg1 <= 1 && arg2 == 0 => {
                self.dnd = arg1 == 1;
                Ok(self)
            }
            SHELL_CTRL_SET_REDUCED_MOTION if arg1 <= 1 && arg2 == 0 => {
                self.reduced_motion = arg1 == 1;
                Ok(self)
            }
            SHELL_CTRL_SET_BRIGHTNESS if (15..=100).contains(&arg1) && arg2 == 0 => Ok(self),
            SHELL_CTRL_WIPE_SESSION if arg1 == 0 && arg2 == 0 => {
                self.overlay = 0;
                Ok(self)
            }
            _ => Err(UiCallError::new(
                RBusError::Invalid,
                "invalid_shell_control",
            )),
        }
    }

    pub const fn overlay_str(self) -> &'static str {
        match self.overlay {
            0 => "none",
            1 => "control_center",
            2 => "drawer",
            3 => "overview",
            4 => "snap_picker",
            5 => "clipboard",
            _ => "none",
        }
    }

    pub const fn drawer_tab_str(self) -> &'static str {
        match self.drawer_tab {
            0 => "performance",
            1 => "ai_cow",
            2 => "notifications",
            3 => "focus",
            _ => "performance",
        }
    }
}

pub fn parse_power_profile(raw: &str) -> Option<u8> {
    if raw.eq_ignore_ascii_case("powersave") {
        Some(0)
    } else if raw.eq_ignore_ascii_case("balanced") {
        Some(1)
    } else if raw.eq_ignore_ascii_case("performance") {
        Some(2)
    } else {
        None
    }
}

pub fn parse_shell_overlay(raw: &str) -> Option<u8> {
    if raw.eq_ignore_ascii_case("none") {
        Some(0)
    } else if raw.eq_ignore_ascii_case("control_center") {
        Some(1)
    } else if raw.eq_ignore_ascii_case("drawer") {
        Some(2)
    } else if raw.eq_ignore_ascii_case("overview") {
        Some(3)
    } else if raw.eq_ignore_ascii_case("snap_picker") {
        Some(4)
    } else if raw.eq_ignore_ascii_case("clipboard") {
        Some(5)
    } else {
        None
    }
}

pub fn parse_drawer_tab(raw: &str) -> Option<u8> {
    if raw.eq_ignore_ascii_case("performance") || raw.eq_ignore_ascii_case("perf") {
        Some(0)
    } else if raw.eq_ignore_ascii_case("ai_cow") || raw.eq_ignore_ascii_case("ai") {
        Some(1)
    } else if raw.eq_ignore_ascii_case("notifications") || raw.eq_ignore_ascii_case("inbox") {
        Some(2)
    } else if raw.eq_ignore_ascii_case("focus") {
        Some(3)
    } else {
        None
    }
}

pub fn parse_tiling_mode(raw: &str) -> Option<u64> {
    if raw.eq_ignore_ascii_case("off") {
        Some(0)
    } else if raw.eq_ignore_ascii_case("on") {
        Some(1)
    } else if raw.eq_ignore_ascii_case("toggle") {
        Some(2)
    } else {
        None
    }
}

/// Encodes an optional boolean toggle into `0 = keep`, `1 = off`, `2 = on`.
pub const fn tri_state_mode(opt: Option<bool>) -> u64 {
    match opt {
        None => 0,
        Some(false) => 1,
        Some(true) => 2,
    }
}

/// Decodes a `UI_OP_A11Y_STATUS` / `UI_OP_A11Y_CONFIG` 64-byte IPC reply word array.
pub fn decode_a11y_status_reply(reply: [u64; 8]) -> Result<UiA11yStatus, UiCallError> {
    let magnifier_pct =
        u16::try_from(reply[2]).map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
    let scale_pct =
        u16::try_from(reply[3]).map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
    Ok(UiA11yStatus {
        high_contrast: (reply[1] & A11Y_FLAG_HIGH_CONTRAST) != 0,
        screen_reader: (reply[1] & A11Y_FLAG_SCREEN_READER) != 0,
        focus_ring: (reply[1] & A11Y_FLAG_FOCUS_RING) != 0,
        magnifier_pct,
        scale_pct,
        log_count: reply[4],
        zero_copy_presents: reply[5],
        monitor_count: reply[6],
    })
}

/// Decodes `UI_OP_A11Y_LOG` binary VMO response bytes.
pub fn decode_a11y_log_payload(bytes: &[u8]) -> Result<Vec<UiA11yEntry>, UiCallError> {
    let mut r = Reader::new(bytes);
    let count = r.read_u32()? as usize;
    if count > MAX_SR_ENTRIES {
        return Err(UiCallError::new(RBusError::Io, "ipc_protocol"));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(UiA11yEntry {
            seq: r.read_u64()?,
            window_id: r.read_u32()?,
            node_id: r.read_u32()?,
            role: r.read_str(32)?,
            name: r.read_str(MAX_SR_FIELD_BYTES)?,
            text: r.read_str(MAX_SR_FIELD_BYTES)?,
            value: r.read_str(MAX_SR_FIELD_BYTES)?,
            announcement: r.read_str(MAX_SR_ANNOUNCE_BYTES)?,
        });
    }
    r.finish()?;
    Ok(out)
}

/// Decodes `UI_OP_MONITORS` binary VMO response bytes.
pub fn decode_monitors_payload(bytes: &[u8]) -> Result<Vec<UiMonitorDesc>, UiCallError> {
    let mut r = Reader::new(bytes);
    let count = r.read_u32()? as usize;
    if count > MAX_MONITORS {
        return Err(UiCallError::new(RBusError::Io, "ipc_protocol"));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let id = r.read_u32()?;
        let x = r.read_i32()?;
        let y = r.read_i32()?;
        let width = r.read_u32()?;
        let height = r.read_u32()?;
        let scale_pct = r.read_u16()?;
        let flags = r.read_u8()?;
        let name = r.read_str(MAX_MONITOR_NAME_BYTES)?;
        out.push(UiMonitorDesc {
            id,
            name,
            x,
            y,
            width,
            height,
            scale_pct,
            primary: (flags & MONITOR_FLAG_PRIMARY) != 0,
            active: (flags & MONITOR_FLAG_ACTIVE) != 0,
        });
    }
    r.finish()?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_str(out: &mut Vec<u8>, s: &str) {
        out.extend_from_slice(&(s.len() as u16).to_le_bytes());
        out.extend_from_slice(s.as_bytes());
    }

    #[test]
    fn ext_status_log_and_monitors_decode_round_trip() {
        let st = decode_a11y_status_reply([
            0,
            A11Y_FLAG_HIGH_CONTRAST | A11Y_FLAG_SCREEN_READER | A11Y_FLAG_FOCUS_RING,
            150,
            200,
            4,
            7,
            2,
            0,
        ])
        .unwrap();
        assert!(st.high_contrast && st.screen_reader && st.focus_ring);
        assert_eq!(
            (
                st.magnifier_pct,
                st.scale_pct,
                st.log_count,
                st.zero_copy_presents,
                st.monitor_count
            ),
            (150, 200, 4, 7, 2)
        );

        let mut log_buf = Vec::new();
        log_buf.extend_from_slice(&1u32.to_le_bytes());
        log_buf.extend_from_slice(&9u64.to_le_bytes());
        log_buf.extend_from_slice(&2u32.to_le_bytes());
        log_buf.extend_from_slice(&5u32.to_le_bytes());
        push_str(&mut log_buf, "button");
        push_str(&mut log_buf, "Apply");
        push_str(&mut log_buf, "Apply");
        push_str(&mut log_buf, "");
        push_str(&mut log_buf, "button: Apply");
        let entries = decode_a11y_log_payload(&log_buf).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            (entries[0].seq, entries[0].window_id, entries[0].node_id),
            (9, 2, 5)
        );
        assert_eq!(entries[0].announcement, "button: Apply");

        let mut mon_buf = Vec::new();
        mon_buf.extend_from_slice(&1u32.to_le_bytes());
        mon_buf.extend_from_slice(&0u32.to_le_bytes());
        mon_buf.extend_from_slice(&0i32.to_le_bytes());
        mon_buf.extend_from_slice(&0i32.to_le_bytes());
        mon_buf.extend_from_slice(&1280u32.to_le_bytes());
        mon_buf.extend_from_slice(&800u32.to_le_bytes());
        mon_buf.extend_from_slice(&150u16.to_le_bytes());
        mon_buf.push(MONITOR_FLAG_PRIMARY | MONITOR_FLAG_ACTIVE);
        push_str(&mut mon_buf, "Primary-0");
        let mons = decode_monitors_payload(&mon_buf).unwrap();
        assert_eq!(mons.len(), 1);
        assert_eq!(
            (mons[0].name.as_str(), mons[0].scale_pct),
            ("Primary-0", 150)
        );
        assert!(mons[0].primary && mons[0].active);
    }

    #[test]
    fn shell_config_bitfield_pack_unpack_patch_and_enum_validation() {
        let cfg = UiShellConfig {
            accent: 3,
            wallpaper: 2,
            layout_mode: 1,
            top_bar_mode: 2,
            controls_side: 1,
            theme_pack: 0,
        };
        let packed = cfg.pack();
        assert_eq!(
            packed,
            3u64 | (2u64 << 8) | (1u64 << 16) | (2u64 << 24) | (1u64 << 32)
        );
        assert_eq!(UiShellConfig::unpack(packed), Ok(cfg));
        assert_eq!(
            (
                cfg.accent_str(),
                cfg.wallpaper_str(),
                cfg.layout_str(),
                cfg.topbar_str(),
                cfg.controls_str(),
                cfg.theme_pack_str(),
            ),
            (
                "amethyst",
                "alabaster",
                "taskbar",
                "floating",
                "left",
                "obsidian"
            )
        );

        let patch = pack_shell_config_patch(
            4,
            1,
            0,
            1,
            0,
            2,
            SHELL_CFG_MASK_ACCENT | SHELL_CFG_MASK_TOPBAR,
        );
        let merged = cfg.apply_patch(patch).unwrap();
        assert_eq!(
            merged,
            UiShellConfig {
                accent: 4,
                wallpaper: 2,
                layout_mode: 1,
                top_bar_mode: 1,
                controls_side: 1,
                theme_pack: 0,
            }
        );

        let pack_patch = pack_shell_config_patch(0, 0, 0, 0, 0, 2, SHELL_CFG_MASK_THEME_PACK);
        let with_tokyo = merged.apply_patch(pack_patch).unwrap();
        assert_eq!(with_tokyo.theme_pack, 2);
        assert_eq!(with_tokyo.theme_pack_str(), "tokyo-night");
        assert_eq!(UiShellConfig::unpack(with_tokyo.pack()), Ok(with_tokyo));

        for bad in [
            pack_shell_config_patch(5, 0, 0, 0, 0, 0, SHELL_CFG_MASK_ACCENT),
            pack_shell_config_patch(0, 4, 0, 0, 0, 0, SHELL_CFG_MASK_WALLPAPER),
            pack_shell_config_patch(0, 0, 2, 0, 0, 0, SHELL_CFG_MASK_LAYOUT),
            pack_shell_config_patch(0, 0, 0, 3, 0, 0, SHELL_CFG_MASK_TOPBAR),
            pack_shell_config_patch(0, 0, 0, 0, 2, 0, SHELL_CFG_MASK_CONTROLS),
            pack_shell_config_patch(0, 0, 0, 0, 0, 3, SHELL_CFG_MASK_THEME),
            pack_shell_config_patch(0, 0, 0, 0, 0, 5, SHELL_CFG_MASK_THEME_PACK),
            pack_shell_config_patch(
                0,
                0,
                0,
                0,
                0,
                1,
                SHELL_CFG_MASK_THEME | SHELL_CFG_MASK_THEME_PACK,
            ),
            pack_shell_config_patch(0, 0, 0, 0, 0, 0, 1 << 7),
            1u64 << 56,
        ] {
            assert!(UiShellConfig::unpack(bad).is_err());
            assert!(cfg.apply_patch(bad).is_err());
        }
    }

    #[test]
    fn m92_telemetry_and_shell_state_wire_round_trip_and_validation() {
        let tel = UiShellTelemetry {
            cpu_pct: 54,
            ram_pct: 71,
            pending_approvals: 2,
            fps: 60,
            power_profile: 2,
            ssh_active: true,
            cow_healthy: true,
            net_online: true,
            bt_enabled: false,
            wifi_connected: true,
            wifi_rssi: -52,
        };
        let packed = tel.pack_u64();
        assert_eq!(UiShellTelemetry::unpack_u64(packed), Ok(tel));
        assert_eq!(tel.power_profile_str(), "performance");
        assert!(UiShellTelemetry::unpack_u64(packed & !(1u64 << 63)).is_err());
        assert!(UiShellTelemetry::unpack_u64((1u64 << 63) | 101).is_err());
        assert!(UiShellTelemetry::unpack_u64((1u64 << 63) | (101u64 << 8)).is_err());
        assert!(UiShellTelemetry::unpack_u64((1u64 << 63) | (3u64 << 32)).is_err());

        let mut st = UiShellState::default();
        st = st.apply_control(SHELL_CTRL_SET_OVERLAY, 2, 3).unwrap();
        st = st.apply_control(SHELL_CTRL_SET_TILING, 2, 0).unwrap();
        st = st.apply_control(SHELL_CTRL_SET_PERF_HUD, 1, 0).unwrap();
        st = st.apply_control(SHELL_CTRL_SET_DND, 1, 0).unwrap();
        st = st
            .apply_control(SHELL_CTRL_SET_REDUCED_MOTION, 1, 0)
            .unwrap();
        let packed_st = st.pack();
        assert_eq!(UiShellState::unpack(packed_st), Ok(st));
        assert_eq!(
            (st.overlay_str(), st.drawer_tab_str()),
            ("drawer", "notifications")
        );
        assert!(st.tiling && st.perf_hud && st.dnd && st.reduced_motion);
        assert!(UiShellState::unpack(6).is_err());
        assert!(UiShellState::unpack(4 << 8).is_err());
        assert!(UiShellState::unpack(1 << 20).is_err());
    }

    #[test]
    fn decode_info_reply_supports_1x_legacy_and_2x_native_hidpi() {
        let legacy = crate::ui_client::decode_info_reply([0, 1280, 800, 32, 5, 2, 7, 0]).unwrap();
        assert_eq!(
            (
                legacy.width,
                legacy.height,
                legacy.physical_width,
                legacy.physical_height,
                legacy.display_scale,
                legacy.bpp
            ),
            (1280, 800, 1280, 800, 1, 32)
        );

        let w3_hidpi = 32u64 | (2u64 << 8) | (2560u64 << 16) | (1600u64 << 32);
        let hidpi =
            crate::ui_client::decode_info_reply([0, 1280, 800, w3_hidpi, 5, 1, 3, 0]).unwrap();
        assert_eq!(
            (
                hidpi.width,
                hidpi.height,
                hidpi.physical_width,
                hidpi.physical_height,
                hidpi.display_scale,
                hidpi.bpp
            ),
            (1280, 800, 2560, 1600, 2, 32)
        );

        // Reject invalid scale > 2 or reserved bits 48..64.
        assert!(
            crate::ui_client::decode_info_reply([0, 1280, 800, 32 | (3 << 8), 0, 0, 0, 0]).is_err()
        );
        assert!(
            crate::ui_client::decode_info_reply([0, 1280, 800, 32 | (1 << 48), 0, 0, 0, 0])
                .is_err()
        );
    }
}
