// SPDX-License-Identifier: Apache-2.0
//! M84/M91 extended compositor IPC opcodes (`25..=33`), types, and VMO binary decoders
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

/// Partial-update bitmask flags in `bits 48..56` of `UI_OP_SET_SHELL_CONFIG` word 1.
pub const SHELL_CFG_MASK_ACCENT: u8 = 1 << 0;
pub const SHELL_CFG_MASK_WALLPAPER: u8 = 1 << 1;
pub const SHELL_CFG_MASK_LAYOUT: u8 = 1 << 2;
pub const SHELL_CFG_MASK_TOPBAR: u8 = 1 << 3;
pub const SHELL_CFG_MASK_CONTROLS: u8 = 1 << 4;
pub const SHELL_CFG_MASK_THEME: u8 = 1 << 5;
pub const SHELL_CFG_MASK_ALL: u8 = 0x3F;

pub const SHELL_CFG_ACCENT_MAX: u8 = 4;
pub const SHELL_CFG_WALLPAPER_MAX: u8 = 3;
pub const SHELL_CFG_LAYOUT_MAX: u8 = 1;
pub const SHELL_CFG_TOPBAR_MAX: u8 = 2;
pub const SHELL_CFG_CONTROLS_MAX: u8 = 1;
pub const SHELL_CFG_THEME_MAX: u8 = 2;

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

/// M91 Aurora Forge v5 desktop shell appearance and layout configuration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UiShellConfig {
    pub accent: u8,
    pub wallpaper: u8,
    pub layout_mode: u8,
    pub top_bar_mode: u8,
    pub controls_side: u8,
}

/// Packs M91 shell configuration fields, optional theme update (`0=unchanged, 1=dark, 2=light`),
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
    /// Packs all five persisted shell configuration fields into `bits 0..40`.
    pub const fn pack(self) -> u64 {
        pack_shell_config_patch(
            self.accent,
            self.wallpaper,
            self.layout_mode,
            self.top_bar_mode,
            self.controls_side,
            0,
            0,
        )
    }

    /// Packs fields with an explicit `theme_opt` and partial `update_mask` (`bits 48..56`).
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
        let theme_opt = ((packed >> 40) & 0xFF) as u8;
        let mask = ((packed >> 48) & 0xFF) as u8;
        let reserved = ((packed >> 56) & 0xFF) as u8;
        if reserved != 0
            || (mask & !SHELL_CFG_MASK_ALL) != 0
            || accent > SHELL_CFG_ACCENT_MAX
            || wallpaper > SHELL_CFG_WALLPAPER_MAX
            || layout_mode > SHELL_CFG_LAYOUT_MAX
            || top_bar_mode > SHELL_CFG_TOPBAR_MAX
            || controls_side > SHELL_CFG_CONTROLS_MAX
            || theme_opt > SHELL_CFG_THEME_MAX
        {
            return Err(UiCallError::new(RBusError::Io, "ipc_protocol"));
        }
        Ok(Self {
            accent,
            wallpaper,
            layout_mode,
            top_bar_mode,
            controls_side,
        })
    }

    /// Applies a masked `UI_OP_SET_SHELL_CONFIG` patch onto `self` without clobbering unmasked fields.
    pub fn apply_patch(self, packed: u64) -> Result<Self, UiCallError> {
        let patch = Self::unpack(packed)
            .map_err(|_| UiCallError::new(RBusError::Invalid, "invalid_shell_config"))?;
        let mask = ((packed >> 48) & 0xFF) as u8;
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
        })
    }

    pub const fn accent_str(self) -> &'static str {
        match self.accent {
            0 => "ember",
            1 => "azure",
            2 => "emerald",
            3 => "amethyst",
            4 => "graphite",
            _ => "ember",
        }
    }

    pub const fn wallpaper_str(self) -> &'static str {
        match self.wallpaper {
            0 => "ember",
            1 => "fjord",
            2 => "alabaster",
            3 => "carbon",
            _ => "ember",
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
            ),
            ("amethyst", "alabaster", "taskbar", "floating", "left")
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
            }
        );

        for bad in [
            pack_shell_config_patch(5, 0, 0, 0, 0, 0, SHELL_CFG_MASK_ACCENT),
            pack_shell_config_patch(0, 4, 0, 0, 0, 0, SHELL_CFG_MASK_WALLPAPER),
            pack_shell_config_patch(0, 0, 2, 0, 0, 0, SHELL_CFG_MASK_LAYOUT),
            pack_shell_config_patch(0, 0, 0, 3, 0, 0, SHELL_CFG_MASK_TOPBAR),
            pack_shell_config_patch(0, 0, 0, 0, 2, 0, SHELL_CFG_MASK_CONTROLS),
            pack_shell_config_patch(0, 0, 0, 0, 0, 3, SHELL_CFG_MASK_THEME),
            pack_shell_config_patch(0, 0, 0, 0, 0, 0, 1 << 7),
            1u64 << 56,
        ] {
            assert!(UiShellConfig::unpack(bad).is_err());
            assert!(cfg.apply_patch(bad).is_err());
        }
    }
}
