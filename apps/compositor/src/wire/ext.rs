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

/// Sub-opcodes in word 1 of `UI_OP_SHELL_CONTROL` (opcode 35).
pub const SHELL_CTRL_QUERY: u64 = 0;
pub const SHELL_CTRL_SET_OVERLAY: u64 = 1;
pub const SHELL_CTRL_SET_TILING: u64 = 2;
pub const SHELL_CTRL_SET_PERF_HUD: u64 = 3;
pub const SHELL_CTRL_SET_DND: u64 = 4;
pub const SHELL_CTRL_SET_REDUCED_MOTION: u64 = 5;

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
    let reserved = packed & 0x7FFF_FFC0_0000_0000;
    valid && cpu <= 100 && ram <= 100 && profile <= 2 && reserved == 0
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
        SHELL_CTRL_QUERY if arg1 == 0 && arg2 == 0 => Some(2),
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
pub const SHELL_CFG_MASK_ALL: u8 = 0x3F;

/// Valid inclusive upper bounds for packed M91 shell configuration enum fields.
pub const SHELL_CFG_ACCENT_MAX: u8 = 4;
pub const SHELL_CFG_WALLPAPER_MAX: u8 = 3;
pub const SHELL_CFG_LAYOUT_MAX: u8 = 1;
pub const SHELL_CFG_TOPBAR_MAX: u8 = 2;
pub const SHELL_CFG_CONTROLS_MAX: u8 = 1;
pub const SHELL_CFG_THEME_MAX: u8 = 2;

/// Mask covering the five persisted shell configuration bytes (`bits 0..40`).
pub const SHELL_CFG_FIELDS_MASK: u64 = 0x0000_00FF_FFFF_FFFF;

/// Packs M91 shell configuration fields, optional theme change (`0=unchanged, 1=dark, 2=light`),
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
    let theme = ((packed >> 40) & 0xFF) as u8;
    let mask = ((packed >> 48) & 0xFF) as u8;
    let reserved = ((packed >> 56) & 0xFF) as u8;
    reserved == 0
        && (mask & !SHELL_CFG_MASK_ALL) == 0
        && accent <= SHELL_CFG_ACCENT_MAX
        && wallpaper <= SHELL_CFG_WALLPAPER_MAX
        && layout <= SHELL_CFG_LAYOUT_MAX
        && topbar <= SHELL_CFG_TOPBAR_MAX
        && controls <= SHELL_CFG_CONTROLS_MAX
        && theme <= SHELL_CFG_THEME_MAX
}

/// Applies masked partial field updates (`bits 0..40`) from `patch` onto `current`,
/// preserving all unmasked fields and keeping `bits 40..64` cleared.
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
    out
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
