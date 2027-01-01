// SPDX-License-Identifier: Apache-2.0
//! M84/M91/M92 extended IPC opcodes (`25..=35`) and shared-VMO binary codecs for accessibility,
//! HiDPI scaling, multi-monitor descriptors, focus cycling, zero-copy surface present,
//! Aurora Forge v5 shell configuration, live shell telemetry, and overlay/tiling control.

use alloc::vec::Vec;

use rustic_ui::WindowId;
use rustic_ui::compositor::{
    A11yConfig, MonitorDesc, QuickDrawerTab, ScreenReaderEntry, ShellOverlayKind,
};

use super::{
    Reply, UI_OP_TRUSTED_PROMPT_DISMISS, UI_OP_TRUSTED_PROMPT_POLL, UI_OP_TRUSTED_PROMPT_SHOW,
    UI_STATUS_BOUNDS, UI_STATUS_OK, WireError, decode_bool_word, decode_window_id, pack_u32_pair,
    unpack_u32_pair, write_str,
};

/// M84 extended compositor opcodes (lockstep with `rbus-broker/src/ui_client/ext.rs`).
pub const UI_OP_A11Y_STATUS: u64 = 25;
pub const UI_OP_A11Y_CONFIG: u64 = 26;
pub const UI_OP_A11Y_LOG: u64 = 27;
pub const UI_OP_FOCUS_CYCLE: u64 = 28;
pub const UI_OP_MONITORS: u64 = 29;
pub const UI_OP_SET_SCALE: u64 = 30;
pub const UI_OP_PRESENT_SURFACE_ZC: u64 = 31;
/// M91 extended shell configuration opcodes (lockstep with `rbus-broker/src/ui_client/ext.rs`).
pub const UI_OP_SET_SHELL_CONFIG: u64 = 32;
pub const UI_OP_GET_SHELL_CONFIG: u64 = 33;
/// M92 live shell telemetry and overlay/tiling control opcodes (lockstep with `rbus-broker/src/ui_client/ext.rs`).
pub const UI_OP_SET_TELEMETRY: u64 = 34;
pub const UI_OP_SHELL_CONTROL: u64 = 35;
/// M102 full-resolution 1:1 dirty-tile surface presentation opcode (lockstep with `rbus-broker/src/ui_client/ext.rs`).
pub const UI_OP_PRESENT_SURFACE_RECT: u64 = 39;
/// Desktop v6 live Wi-Fi SSID label update opcode (lockstep with `rbus-broker/src/ui_client/ext.rs`).
pub const UI_OP_SET_WIFI_SSID: u64 = 40;
/// Maximum UTF-8 byte length accepted by `UI_OP_SET_WIFI_SSID`.
pub const MAX_WIFI_SSID_BYTES: u64 = 64;

/// Flag bits packed into word 3 of `UI_OP_PRESENT_SURFACE_RECT` (opcode 39).
pub const PRESENT_RECT_FLAG_IS_ADMIN: u64 = 1 << 0;
pub const PRESENT_RECT_FLAG_RESET: u64 = 1 << 1;
pub const PRESENT_RECT_FLAG_COMMIT: u64 = 1 << 2;
pub const PRESENT_RECT_FLAGS_MASK: u64 =
    PRESENT_RECT_FLAG_IS_ADMIN | PRESENT_RECT_FLAG_RESET | PRESENT_RECT_FLAG_COMMIT;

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

/// Flag bits packed into word 1 of `UI_OP_SHELL_CONTROL` replies.
pub const SHELL_STATE_FLAG_TILING: u64 = 1 << 16;
pub const SHELL_STATE_FLAG_PERF_HUD: u64 = 1 << 17;
pub const SHELL_STATE_FLAG_DND: u64 = 1 << 18;
pub const SHELL_STATE_FLAG_REDUCED_MOTION: u64 = 1 << 19;

/// Validates a packed `ShellTelemetry::pack_u64()` wire word (`UI_OP_SET_TELEMETRY`, opcode 34):
/// requires bit 63 valid marker, `cpu <= 100`, `ram <= 100`, `power_profile <= 2`, and reserved bits zero.
pub const fn is_valid_shell_telemetry_packed(packed: u64) -> bool {
    let valid = (packed & (1u64 << 63)) != 0;
    let cpu = (packed & 0xFF) as u8;
    let ram = ((packed >> 8) & 0xFF) as u8;
    let profile = ((packed >> 32) & 0x3) as u8;
    let rssi_abs = ((packed >> 40) & 0xFF) as u8;
    let reserved = packed & 0x7FFF_0080_0000_0000;
    valid && cpu <= 100 && ram <= 100 && profile <= 2 && rssi_abs <= 127 && reserved == 0
}

/// Packs active M92 shell overlay, drawer tab, and boolean toggle flags into reply word 1.
pub const fn pack_shell_state(
    overlay: ShellOverlayKind,
    drawer_tab: QuickDrawerTab,
    tiling: bool,
    perf_hud: bool,
    dnd: bool,
    reduced_motion: bool,
) -> u64 {
    (overlay as u64)
        | ((drawer_tab as u64) << 8)
        | ((tiling as u64) << 16)
        | ((perf_hud as u64) << 17)
        | ((dnd as u64) << 18)
        | ((reduced_motion as u64) << 19)
}

/// Validates `(sub_op, arg1, arg2)` for `UI_OP_SHELL_CONTROL` and returns the first trailing zero word index.
pub const fn validate_shell_control_words(sub_op: u64, arg1: u64, arg2: u64) -> Option<usize> {
    match sub_op {
        SHELL_CTRL_QUERY | SHELL_CTRL_WIPE_SESSION | SHELL_CTRL_QUERY_PERF
            if arg1 == 0 && arg2 == 0 =>
        {
            Some(2)
        }
        SHELL_CTRL_SET_OVERLAY if arg1 <= 5 && arg2 <= 4 => {
            if ShellOverlayKind::from_u8(arg1 as u8).is_some()
                && (arg2 == 0 || QuickDrawerTab::from_u8((arg2 - 1) as u8).is_some())
            {
                Some(4)
            } else {
                None
            }
        }
        SHELL_CTRL_SET_TILING if arg1 <= 2 && arg2 == 0 => Some(3),
        SHELL_CTRL_SET_PERF_HUD | SHELL_CTRL_SET_DND | SHELL_CTRL_SET_REDUCED_MOTION
            if arg1 <= 1 && arg2 == 0 =>
        {
            Some(3)
        }
        SHELL_CTRL_SET_BRIGHTNESS if arg1 >= 15 && arg1 <= 100 && arg2 == 0 => Some(3),
        _ => None,
    }
}

/// Partial-update bitmask flags in `bits 48..56` of `UI_OP_SET_SHELL_CONFIG` word 1.
pub const SHELL_CFG_MASK_ACCENT: u8 = 1 << 0;
pub const SHELL_CFG_MASK_WALLPAPER: u8 = 1 << 1;
pub const SHELL_CFG_MASK_LAYOUT: u8 = 1 << 2;
pub const SHELL_CFG_MASK_TOPBAR: u8 = 1 << 3;
pub const SHELL_CFG_MASK_CONTROLS: u8 = 1 << 4;
pub const SHELL_CFG_MASK_THEME: u8 = 1 << 5;
pub const SHELL_CFG_MASK_THEME_PACK: u8 = 1 << 6;
pub const SHELL_CFG_MASK_ALL: u8 = 0x7F;

/// Valid inclusive upper bounds for packed M91/v6 shell configuration enum fields.
pub const SHELL_CFG_ACCENT_MAX: u8 = 4;
pub const SHELL_CFG_WALLPAPER_MAX: u8 = 3;
pub const SHELL_CFG_LAYOUT_MAX: u8 = 1;
pub const SHELL_CFG_TOPBAR_MAX: u8 = 2;
pub const SHELL_CFG_CONTROLS_MAX: u8 = 1;
pub const SHELL_CFG_THEME_MAX: u8 = 2;
pub const SHELL_CFG_THEME_PACK_MAX: u8 = 4;

/// Mask covering the six persisted shell configuration bytes (`bits 0..48`, including `theme_pack`).
pub const SHELL_CFG_FIELDS_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

/// Packs M91/v6 shell configuration fields, optional theme/theme-pack byte (`bits 40..48`),
/// and partial `update_mask` (`bits 48..56`) into a single `u64` wire word.
pub const fn pack_shell_config(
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

/// Validates all enum fields, update-mask bits, and reserved top byte (`bits 56..64`)
/// of a packed `UI_OP_SET_SHELL_CONFIG` word.
pub const fn is_valid_shell_config_packed(packed: u64) -> bool {
    let accent = (packed & 0xFF) as u8;
    let wallpaper = ((packed >> 8) & 0xFF) as u8;
    let layout = ((packed >> 16) & 0xFF) as u8;
    let topbar = ((packed >> 24) & 0xFF) as u8;
    let controls = ((packed >> 32) & 0xFF) as u8;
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
    reserved == 0
        && (mask & !SHELL_CFG_MASK_ALL) == 0
        && accent <= SHELL_CFG_ACCENT_MAX
        && wallpaper <= SHELL_CFG_WALLPAPER_MAX
        && layout <= SHELL_CFG_LAYOUT_MAX
        && topbar <= SHELL_CFG_TOPBAR_MAX
        && controls <= SHELL_CFG_CONTROLS_MAX
        && lane5_ok
}

/// Applies masked partial field updates (`bits 0..48`) from `patch` onto `current`,
/// preserving all unmasked fields and keeping `bits 48..64` cleared.
pub const fn apply_shell_config_patch(current: u64, patch: u64) -> u64 {
    let mask = ((patch >> 48) & 0xFF) as u8;
    let mut out = current & SHELL_CFG_FIELDS_MASK;
    if (mask & SHELL_CFG_MASK_ACCENT) != 0 {
        out = (out & !0xFF) | (patch & 0xFF);
    }
    if (mask & SHELL_CFG_MASK_WALLPAPER) != 0 {
        out = (out & !0xFF00) | (patch & 0xFF00);
    }
    if (mask & SHELL_CFG_MASK_LAYOUT) != 0 {
        out = (out & !0x00FF_0000) | (patch & 0x00FF_0000);
    }
    if (mask & SHELL_CFG_MASK_TOPBAR) != 0 {
        out = (out & !0xFF00_0000) | (patch & 0xFF00_0000);
    }
    if (mask & SHELL_CFG_MASK_CONTROLS) != 0 {
        out = (out & !0x00FF_0000_0000) | (patch & 0x00FF_0000_0000);
    }
    if (mask & SHELL_CFG_MASK_THEME_PACK) != 0 {
        out = (out & !0x0000_FF00_0000_0000) | (patch & 0x0000_FF00_0000_0000);
    } else if (mask & SHELL_CFG_MASK_THEME) != 0 {
        let theme_opt = ((patch >> 40) & 0xFF) as u8;
        let cur_pack = ((out >> 40) & 0xFF) as u8;
        let next_pack: u64 = match theme_opt {
            1 => {
                if cur_pack == 1 {
                    0
                } else {
                    cur_pack as u64
                }
            }
            2 => 1,
            _ => cur_pack as u64,
        };
        out = (out & !0x0000_FF00_0000_0000) | (next_pack << 40);
    }
    out
}

/// Packs `(bpp, display_scale, physical_width, physical_height)` into `UI_OP_INFO` reply word 3.
///
/// When `display_scale <= 1` and physical dimensions match logical dimensions, bits `8..64`
/// remain zero (`w3 == bpp as u64`) for 100% backwards compatibility with 1x clients/tests.
pub const fn pack_bpp_hidpi(
    bpp: u8,
    display_scale: u8,
    physical_width: u32,
    physical_height: u32,
    logical_width: u32,
    logical_height: u32,
) -> u64 {
    if display_scale <= 1 && physical_width == logical_width && physical_height == logical_height {
        return bpp as u64;
    }
    let ds = if display_scale > 2 {
        2
    } else if display_scale == 0 {
        1
    } else {
        display_scale
    };
    let pw = if physical_width > u16::MAX as u32 {
        u16::MAX as u64
    } else {
        physical_width as u64
    };
    let ph = if physical_height > u16::MAX as u32 {
        u16::MAX as u64
    } else {
        physical_height as u64
    };
    (bpp as u64) | ((ds as u64) << 8) | (pw << 16) | (ph << 32)
}

/// Flag bits in `UI_OP_A11Y_STATUS` / `UI_OP_A11Y_CONFIG` word 1.
pub const A11Y_FLAG_HIGH_CONTRAST: u64 = 1 << 0;
pub const A11Y_FLAG_SCREEN_READER: u64 = 1 << 1;
pub const A11Y_FLAG_FOCUS_RING: u64 = 1 << 2;

/// Flag bits in encoded [`MonitorDesc`] records.
pub const MONITOR_FLAG_PRIMARY: u8 = 1 << 0;
pub const MONITOR_FLAG_ACTIVE: u8 = 1 << 1;

const MAX_SR_FIELD_BYTES: usize = 256;
const MAX_SR_ANNOUNCE_BYTES: usize = 512;
const MAX_MONITOR_NAME_BYTES: usize = 64;

/// Decoded arguments for `UI_OP_PRESENT_SURFACE_ZC` (opcode 31).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PresentZcArgs {
    pub window_id: WindowId,
    pub caller_pid: u64,
    pub is_admin: bool,
    pub in_offset: u64,
    pub in_len: u64,
    pub width: u32,
    pub height: u32,
    pub stride_pixels: u32,
    pub scale: u32,
}

/// Decoded arguments for `UI_OP_PRESENT_SURFACE_RECT` (opcode 39, `M102`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PresentRectArgs {
    pub window_id: WindowId,
    pub caller_pid: u64,
    pub is_admin: bool,
    pub reset: bool,
    pub commit: bool,
    pub in_offset: u64,
    pub in_len: u64,
    pub dst_x: u32,
    pub dst_y: u32,
    pub width: u32,
    pub height: u32,
}

/// Packs `(is_admin, reset, commit)` into word 3 of `UI_OP_PRESENT_SURFACE_RECT`.
pub const fn pack_present_rect_flags(is_admin: bool, reset: bool, commit: bool) -> u64 {
    (is_admin as u64) | ((reset as u64) << 1) | ((commit as u64) << 2)
}

/// Encodes [`PresentRectArgs`] into the 8-word control frame for `UI_OP_PRESENT_SURFACE_RECT`.
pub const fn encode_present_rect_words(p: PresentRectArgs) -> [u64; 8] {
    [
        UI_OP_PRESENT_SURFACE_RECT,
        p.window_id as u64,
        p.caller_pid,
        pack_present_rect_flags(p.is_admin, p.reset, p.commit),
        p.in_offset,
        p.in_len,
        pack_u32_pair(p.dst_x, p.dst_y),
        pack_u32_pair(p.width, p.height),
    ]
}

/// Decodes and validates an 8-word `UI_OP_PRESENT_SURFACE_RECT` control frame.
pub fn decode_present_rect_words(w: [u64; 8]) -> Result<PresentRectArgs, WireError> {
    if w[5] == 0 || (w[3] & !PRESENT_RECT_FLAGS_MASK) != 0 {
        return Err(WireError::Invalid);
    }
    let (dst_x, dst_y) = unpack_u32_pair(w[6]);
    let (width, height) = unpack_u32_pair(w[7]);
    Ok(PresentRectArgs {
        window_id: decode_window_id(w[1])?,
        caller_pid: w[2],
        is_admin: (w[3] & PRESENT_RECT_FLAG_IS_ADMIN) != 0,
        reset: (w[3] & PRESENT_RECT_FLAG_RESET) != 0,
        commit: (w[3] & PRESENT_RECT_FLAG_COMMIT) != 0,
        in_offset: w[4],
        in_len: w[5],
        dst_x,
        dst_y,
        width,
        height,
    })
}

/// Builds an `OK` reply for `UI_OP_PRESENT_SURFACE_RECT`.
pub const fn reply_present_rect(pixel_count: u64, blits: u64) -> Reply {
    ok_words(pixel_count, blits, 0, 0, 0, 0)
}

/// Decoded M84/M91/M92 extended compositor IPC requests (opcodes `25..=35`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtRequest {
    A11yStatus,
    A11yConfig(u64, u64, u64, u64),
    A11yLog(u64, u64, u64),
    FocusCycle(WindowId, bool, u64, u64),
    Monitors(u64, u64, u64, u32, u32, u16),
    SetScale(u16),
    PresentSurfaceZc(PresentZcArgs),
    SetShellConfig(u64),
    GetShellConfig,
    SetTelemetry(u64),
    ShellControl(u64, u64, u64),
    TrustedPromptShow(u64, u64),
    TrustedPromptPoll,
    TrustedPromptDismiss(u64),
    SetWifiSsid(u64, u64),
}

impl ExtRequest {
    pub const fn encode_words(self) -> [u64; 8] {
        match self {
            Self::A11yStatus => [UI_OP_A11Y_STATUS, 0, 0, 0, 0, 0, 0, 0],
            Self::A11yConfig(hc, sr, mag, fr) => [UI_OP_A11Y_CONFIG, hc, sr, mag, fr, 0, 0, 0],
            Self::A11yLog(off, cap, lim) => [UI_OP_A11Y_LOG, off, cap, lim, 0, 0, 0, 0],
            Self::FocusCycle(wid, rev, off, cap) => {
                [UI_OP_FOCUS_CYCLE, wid as u64, rev as u64, off, cap, 0, 0, 0]
            }
            Self::Monitors(off, cap, mode, sw, sh, sc) => [
                UI_OP_MONITORS,
                off,
                cap,
                mode,
                pack_u32_pair(sw, sh),
                sc as u64,
                0,
                0,
            ],
            Self::SetScale(sc) => [UI_OP_SET_SCALE, sc as u64, 0, 0, 0, 0, 0, 0],
            Self::PresentSurfaceZc(p) => [
                UI_OP_PRESENT_SURFACE_ZC,
                p.window_id as u64,
                p.caller_pid,
                p.is_admin as u64,
                p.in_offset,
                p.in_len,
                pack_u32_pair(p.width, p.height),
                pack_u32_pair(p.stride_pixels, if p.scale <= 1 { 0 } else { p.scale }),
            ],
            Self::SetShellConfig(packed) => [UI_OP_SET_SHELL_CONFIG, packed, 0, 0, 0, 0, 0, 0],
            Self::GetShellConfig => [UI_OP_GET_SHELL_CONFIG, 0, 0, 0, 0, 0, 0, 0],
            Self::SetTelemetry(packed) => [UI_OP_SET_TELEMETRY, packed, 0, 0, 0, 0, 0, 0],
            Self::ShellControl(sub_op, arg1, arg2) => {
                [UI_OP_SHELL_CONTROL, sub_op, arg1, arg2, 0, 0, 0, 0]
            }
            Self::TrustedPromptShow(in_off, in_len) => {
                [UI_OP_TRUSTED_PROMPT_SHOW, in_off, in_len, 0, 0, 0, 0, 0]
            }
            Self::TrustedPromptPoll => [UI_OP_TRUSTED_PROMPT_POLL, 0, 0, 0, 0, 0, 0, 0],
            Self::TrustedPromptDismiss(prompt_id) => {
                [UI_OP_TRUSTED_PROMPT_DISMISS, prompt_id, 0, 0, 0, 0, 0, 0]
            }
            Self::SetWifiSsid(in_off, in_len) => {
                [UI_OP_SET_WIFI_SSID, in_off, in_len, 0, 0, 0, 0, 0]
            }
        }
    }

    pub fn decode_words(w: [u64; 8]) -> Result<(Self, usize), WireError> {
        match w[0] {
            UI_OP_A11Y_STATUS => Ok((Self::A11yStatus, 1)),
            UI_OP_A11Y_CONFIG
                if w[1] <= 2
                    && w[2] <= 2
                    && (w[3] == 0 || (100..=200).contains(&w[3]))
                    && w[4] <= 2 =>
            {
                Ok((Self::A11yConfig(w[1], w[2], w[3], w[4]), 5))
            }
            UI_OP_A11Y_LOG if w[2] != 0 => Ok((Self::A11yLog(w[1], w[2], w[3]), 4)),
            UI_OP_FOCUS_CYCLE if w[4] != 0 => Ok((
                Self::FocusCycle(decode_window_id(w[1])?, decode_bool_word(w[2])?, w[3], w[4]),
                5,
            )),
            UI_OP_MONITORS if w[2] != 0 && w[3] <= 2 => {
                let (sw, sh) = unpack_u32_pair(w[4]);
                let sc = u16::try_from(w[5]).map_err(|_| WireError::Invalid)?;
                Ok((Self::Monitors(w[1], w[2], w[3], sw, sh, sc), 6))
            }
            UI_OP_SET_SCALE => {
                let sc = u16::try_from(w[1]).map_err(|_| WireError::Invalid)?;
                Ok((Self::SetScale(sc), 2))
            }
            UI_OP_PRESENT_SURFACE_ZC if w[5] != 0 => {
                let (width, height) = unpack_u32_pair(w[6]);
                let (stride_pixels, scale) = unpack_u32_pair(w[7]);
                if scale > 4 {
                    return Err(WireError::Invalid);
                }
                Ok((
                    Self::PresentSurfaceZc(PresentZcArgs {
                        window_id: decode_window_id(w[1])?,
                        caller_pid: w[2],
                        is_admin: decode_bool_word(w[3])?,
                        in_offset: w[4],
                        in_len: w[5],
                        width,
                        height,
                        stride_pixels,
                        scale,
                    }),
                    8,
                ))
            }
            UI_OP_SET_SHELL_CONFIG if is_valid_shell_config_packed(w[1]) => {
                Ok((Self::SetShellConfig(w[1]), 2))
            }
            UI_OP_GET_SHELL_CONFIG => Ok((Self::GetShellConfig, 1)),
            UI_OP_SET_TELEMETRY if is_valid_shell_telemetry_packed(w[1]) => {
                Ok((Self::SetTelemetry(w[1]), 2))
            }
            UI_OP_SHELL_CONTROL => {
                let trailing_start =
                    validate_shell_control_words(w[1], w[2], w[3]).ok_or(WireError::Invalid)?;
                Ok((Self::ShellControl(w[1], w[2], w[3]), trailing_start))
            }
            UI_OP_TRUSTED_PROMPT_SHOW if w[2] != 0 => Ok((Self::TrustedPromptShow(w[1], w[2]), 3)),
            UI_OP_TRUSTED_PROMPT_POLL => Ok((Self::TrustedPromptPoll, 1)),
            UI_OP_TRUSTED_PROMPT_DISMISS => Ok((Self::TrustedPromptDismiss(w[1]), 2)),
            UI_OP_SET_WIFI_SSID if w[2] <= MAX_WIFI_SSID_BYTES => {
                Ok((Self::SetWifiSsid(w[1], w[2]), 3))
            }
            _ => Err(WireError::Invalid),
        }
    }
}

const fn ok_words(w1: u64, w2: u64, w3: u64, w4: u64, w5: u64, w6: u64) -> Reply {
    Reply {
        status: UI_STATUS_OK,
        w1,
        w2,
        w3,
        w4,
        w5,
        w6,
    }
}

pub const fn reply_a11y_status(
    cfg: A11yConfig,
    scale_pct: u16,
    log_n: u64,
    zc_n: u64,
    mon_n: u64,
) -> Reply {
    let flags = ((cfg.high_contrast as u64) * A11Y_FLAG_HIGH_CONTRAST)
        | ((cfg.screen_reader as u64) * A11Y_FLAG_SCREEN_READER)
        | ((cfg.focus_ring as u64) * A11Y_FLAG_FOCUS_RING);
    ok_words(
        flags,
        cfg.magnifier_pct as u64,
        scale_pct as u64,
        log_n,
        zc_n,
        mon_n,
    )
}

pub const fn reply_focus_cycle(has_node: bool, node_id: u32, byte_len: u64, blits: u64) -> Reply {
    ok_words(has_node as u64, node_id as u64, byte_len, blits, 0, 0)
}

pub const fn reply_set_scale(active_scale_pct: u16, blits: u64) -> Reply {
    ok_words(active_scale_pct as u64, blits, 0, 0, 0, 0)
}

pub const fn reply_present_zc(pixel_count: u64, blits: u64, zc_presents: u64) -> Reply {
    ok_words(pixel_count, blits, zc_presents, 0, 0, 0)
}

impl Reply {
    /// Builds an `OK` reply returning `[UI_STATUS_OK, packed, 0, 0, 0, 0, 0, 0]` for
    /// `UI_OP_SET_SHELL_CONFIG` and `UI_OP_GET_SHELL_CONFIG`.
    pub const fn shell_config(packed: u64) -> Self {
        ok_words(packed, 0, 0, 0, 0, 0)
    }

    /// Builds an `OK` reply returning `[UI_STATUS_OK, packed, blits, 0, 0, 0, 0, 0]` for
    /// `UI_OP_SET_TELEMETRY`.
    pub const fn shell_telemetry(packed: u64, blits: u64) -> Self {
        ok_words(packed, blits, 0, 0, 0, 0)
    }

    /// Builds an `OK` reply returning `[UI_STATUS_OK, packed_state, 0, 0, 0, 0, 0, 0]` for
    /// `UI_OP_SHELL_CONTROL`.
    pub const fn shell_state(packed: u64) -> Self {
        ok_words(packed, 0, 0, 0, 0, 0)
    }

    /// Builds an `OK` reply for `SHELL_CTRL_QUERY_PERF`:
    /// - `word[1] = (avg_frame_us as u64) | ((last_frame_us as u64) << 32)`
    /// - `word[2] = (frames_rendered as u64) | ((last_dirty_pct as u64) << 32) | ((simd_level as u64) << 40)`
    pub const fn shell_perf(
        avg_frame_us: u32,
        last_frame_us: u32,
        frames_rendered: u32,
        last_dirty_pct: u8,
        simd_level: u8,
    ) -> Self {
        let w1 = (avg_frame_us as u64) | ((last_frame_us as u64) << 32);
        let w2 = (frames_rendered as u64)
            | ((last_dirty_pct as u64) << 32)
            | ((simd_level as u64) << 40);
        ok_words(w1, w2, 0, 0, 0, 0)
    }
}

fn write_trunc(out: &mut Vec<u8>, s: &str, max_bytes: usize) -> Result<(), u64> {
    let mut end = s.len().min(max_bytes);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    write_str(out, &s[..end], max_bytes)
}

/// Encodes up to the latest `limit` [`ScreenReaderEntry`] items (`0` = all) for `UI_OP_A11Y_LOG`.
pub fn encode_a11y_log(
    entries: &[ScreenReaderEntry],
    limit: usize,
) -> Result<(Vec<u8>, usize), u64> {
    let take = if limit == 0 {
        entries.len()
    } else {
        limit.min(entries.len())
    };
    let slice = &entries[entries.len().saturating_sub(take)..];
    let count = u32::try_from(slice.len()).map_err(|_| UI_STATUS_BOUNDS)?;
    let mut out = Vec::new();
    out.extend_from_slice(&count.to_le_bytes());
    for e in slice {
        out.extend_from_slice(&e.seq.to_le_bytes());
        out.extend_from_slice(&e.window_id.to_le_bytes());
        out.extend_from_slice(&e.node_id.to_le_bytes());
        write_trunc(&mut out, &e.role, 32)?;
        write_trunc(&mut out, &e.name, MAX_SR_FIELD_BYTES)?;
        write_trunc(&mut out, &e.text, MAX_SR_FIELD_BYTES)?;
        write_trunc(&mut out, &e.value, MAX_SR_FIELD_BYTES)?;
        write_trunc(&mut out, &e.announcement, MAX_SR_ANNOUNCE_BYTES)?;
    }
    Ok((out, slice.len()))
}

/// Encodes active [`MonitorDesc`] records for `UI_OP_MONITORS`.
pub fn encode_monitors(monitors: &[MonitorDesc]) -> Result<(Vec<u8>, usize), u64> {
    let count = u32::try_from(monitors.len()).map_err(|_| UI_STATUS_BOUNDS)?;
    let mut out = Vec::new();
    out.extend_from_slice(&count.to_le_bytes());
    for m in monitors {
        out.extend_from_slice(&m.id.to_le_bytes());
        out.extend_from_slice(&m.x.to_le_bytes());
        out.extend_from_slice(&m.y.to_le_bytes());
        out.extend_from_slice(&m.width.to_le_bytes());
        out.extend_from_slice(&m.height.to_le_bytes());
        out.extend_from_slice(&m.scale_pct.to_le_bytes());
        let flags = (u8::from(m.primary) * MONITOR_FLAG_PRIMARY)
            | (u8::from(m.active) * MONITOR_FLAG_ACTIVE);
        out.push(flags);
        write_trunc(&mut out, &m.name, MAX_MONITOR_NAME_BYTES)?;
    }
    Ok((out, monitors.len()))
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use rustic_ui::{Color, PixelFormat, Rect};

    use super::*;
    use crate::service::{BlitSink, CompositorService};
    use crate::wire::{
        Request, UI_STATUS_BOUNDS, UI_STATUS_INVALID, UI_STATUS_NO_VMO, UI_STATUS_NOT_FOUND,
        UI_STATUS_OUT_OF_BOUNDS, UI_STATUS_UNAUTHORIZED,
    };

    struct CountingGopSink {
        w: u32,
        h: u32,
    }

    impl BlitSink for CountingGopSink {
        fn is_gop(&self) -> bool {
            true
        }
        fn bpp(&self) -> u8 {
            32
        }
        fn pitch(&self) -> u32 {
            self.w * 4
        }
        fn fb_width(&self) -> u32 {
            self.w
        }
        fn fb_height(&self) -> u32 {
            self.h
        }
        fn pixel_format(&self) -> PixelFormat {
            PixelFormat::BGRX32
        }
        fn write_row_u32(&mut self, _byte_offset: usize, _pixels: &[u32]) {}
        fn write_row_bytes(&mut self, _byte_offset: usize, _bytes: &[u8]) {}
    }

    #[test]
    fn present_surface_rect_wire_roundtrip_and_invalid_flag_rejection() {
        let args = PresentRectArgs {
            window_id: 3,
            caller_pid: 42,
            is_admin: true,
            reset: true,
            commit: true,
            in_offset: 16,
            in_len: 256,
            dst_x: 12,
            dst_y: 24,
            width: 8,
            height: 8,
        };
        let req = Request::PresentSurfaceRect(args);
        assert_eq!(Request::decode(&req.encode()), Ok(req));

        // Reject reserved flag bits, zero in_len, and zero window_id.
        let mut bad_flags = encode_present_rect_words(args);
        bad_flags[3] |= 1 << 3;
        assert_eq!(
            decode_present_rect_words(bad_flags),
            Err(WireError::Invalid)
        );

        let mut zero_len = encode_present_rect_words(args);
        zero_len[5] = 0;
        assert_eq!(decode_present_rect_words(zero_len), Err(WireError::Invalid));

        let mut zero_wid = encode_present_rect_words(args);
        zero_wid[1] = 0;
        assert_eq!(decode_present_rect_words(zero_wid), Err(WireError::Invalid));
    }

    #[test]
    fn present_surface_rect_accumulates_tiles_commits_enforces_auth_and_bounds() {
        let mut svc = CompositorService::new(640, 480, CountingGopSink { w: 640, h: 480 });
        let mut vmo = vec![0u8; 65_536];
        vmo[..7].copy_from_slice(b"Firefox");
        let open = svc.dispatch(
            Request::OpenWindow {
                owner_pid: 17,
                title_offset: 0,
                title_len: 7,
                bounds: Rect::new(20, 40, 220, 180),
                flags: 0,
            },
            Some(&mut vmo),
        );
        assert_eq!(open.status, UI_STATUS_OK);
        let wid = open.w1 as u32;
        let client = svc.desktop().window(wid).unwrap().client_rect();
        let blits_before = svc.blits();

        // Tile 1 (red) with reset=true, commit=false -> must NOT render_and_blit yet!
        let red = 0xFFE0_2030u32;
        for i in 0..64 {
            vmo[i * 4..(i + 1) * 4].copy_from_slice(&red.to_le_bytes());
        }
        let r1 = svc.dispatch(
            Request::PresentSurfaceRect(PresentRectArgs {
                window_id: wid,
                caller_pid: 17,
                is_admin: false,
                reset: true,
                commit: false,
                in_offset: 0,
                in_len: 256,
                dst_x: 0,
                dst_y: 0,
                width: 8,
                height: 8,
            }),
            Some(&mut vmo),
        );
        assert_eq!((r1.status, r1.w1, r1.w2), (UI_STATUS_OK, 64, blits_before));
        assert_eq!(svc.blits(), blits_before);

        // Unauthorized non-owner non-admin rejected cleanly.
        let unauth = svc.dispatch(
            Request::PresentSurfaceRect(PresentRectArgs {
                window_id: wid,
                caller_pid: 99,
                is_admin: false,
                reset: false,
                commit: true,
                in_offset: 0,
                in_len: 256,
                dst_x: 16,
                dst_y: 16,
                width: 8,
                height: 8,
            }),
            Some(&mut vmo),
        );
        assert_eq!(unauth.status, UI_STATUS_UNAUTHORIZED);
        assert_eq!(svc.blits(), blits_before);

        // Tile 2 (blue) from admin with reset=false, commit=true -> blits increments once
        // and BOTH tile 1 and tile 2 survive pixel-for-pixel!
        let blue = 0xFF10_60F0u32;
        for i in 0..64 {
            vmo[i * 4..(i + 1) * 4].copy_from_slice(&blue.to_le_bytes());
        }
        let r2 = svc.dispatch(
            Request::PresentSurfaceRect(PresentRectArgs {
                window_id: wid,
                caller_pid: 99,
                is_admin: true,
                reset: false,
                commit: true,
                in_offset: 0,
                in_len: 256,
                dst_x: 20,
                dst_y: 16,
                width: 8,
                height: 8,
            }),
            Some(&mut vmo),
        );
        assert_eq!(
            (r2.status, r2.w1, r2.w2),
            (UI_STATUS_OK, 64, blits_before + 1)
        );
        let surf = svc
            .desktop()
            .window(wid)
            .unwrap()
            .client_surface
            .as_ref()
            .unwrap();
        assert_eq!(surf.get_pixel(0, 0), Some(Color::from_argb_u32(red)));
        assert_eq!(surf.get_pixel(7, 7), Some(Color::from_argb_u32(red)));
        assert_eq!(surf.get_pixel(20, 16), Some(Color::from_argb_u32(blue)));
        assert_eq!(surf.get_pixel(27, 23), Some(Color::from_argb_u32(blue)));

        // Bounds & error rejections: out-of-bounds rect, truncated VMO slice, zero dim, no VMO, bad window.
        let oob = svc.dispatch(
            Request::PresentSurfaceRect(PresentRectArgs {
                window_id: wid,
                caller_pid: 17,
                is_admin: false,
                reset: false,
                commit: false,
                in_offset: 0,
                in_len: 256,
                dst_x: client.w,
                dst_y: 0,
                width: 8,
                height: 8,
            }),
            Some(&mut vmo),
        );
        assert_eq!(oob.status, UI_STATUS_OUT_OF_BOUNDS);

        let short = svc.dispatch(
            Request::PresentSurfaceRect(PresentRectArgs {
                window_id: wid,
                caller_pid: 17,
                is_admin: false,
                reset: false,
                commit: false,
                in_offset: 0,
                in_len: 128,
                dst_x: 0,
                dst_y: 0,
                width: 8,
                height: 8,
            }),
            Some(&mut vmo),
        );
        assert_eq!(short.status, UI_STATUS_BOUNDS);

        let zero_dim = svc.dispatch(
            Request::PresentSurfaceRect(PresentRectArgs {
                window_id: wid,
                caller_pid: 17,
                is_admin: false,
                reset: false,
                commit: false,
                in_offset: 0,
                in_len: 256,
                dst_x: 0,
                dst_y: 0,
                width: 0,
                height: 8,
            }),
            Some(&mut vmo),
        );
        assert_eq!(zero_dim.status, UI_STATUS_INVALID);

        let no_vmo = svc.dispatch(
            Request::PresentSurfaceRect(PresentRectArgs {
                window_id: wid,
                caller_pid: 17,
                is_admin: false,
                reset: false,
                commit: false,
                in_offset: 0,
                in_len: 256,
                dst_x: 0,
                dst_y: 0,
                width: 8,
                height: 8,
            }),
            None,
        );
        assert_eq!(no_vmo.status, UI_STATUS_NO_VMO);

        let missing = svc.dispatch(
            Request::PresentSurfaceRect(PresentRectArgs {
                window_id: 999,
                caller_pid: 17,
                is_admin: true,
                reset: false,
                commit: false,
                in_offset: 0,
                in_len: 256,
                dst_x: 0,
                dst_y: 0,
                width: 8,
                height: 8,
            }),
            Some(&mut vmo),
        );
        assert_eq!(missing.status, UI_STATUS_NOT_FOUND);
    }
}
