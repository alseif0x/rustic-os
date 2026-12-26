// SPDX-License-Identifier: Apache-2.0
//! M84 extended compositor IPC opcodes (`25..=31`), types, and VMO binary decoders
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
}
