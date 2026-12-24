// SPDX-License-Identifier: Apache-2.0
//! Abstract `compositor` backend trait and Ring-3 IPC + 128 KiB shared-VMO client for `rbus-broker`.

use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::RBusError;

/// Error returned by a [`UiBackend`] call, carrying both an [`RBusError`] status
/// and a stable machine-readable snake_case reason string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UiCallError {
    pub rbus_error: RBusError,
    pub detail: &'static str,
}

impl UiCallError {
    pub const fn new(rbus_error: RBusError, detail: &'static str) -> Self {
        Self { rbus_error, detail }
    }
}

/// Compositor display and windowing status returned by [`UiBackend::info`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UiInfo {
    pub width: u32,
    pub height: u32,
    pub bpp: u8,
    pub gop: bool,
    pub gpu_accel: bool,
    pub windows: u64,
    pub blits: u64,
}

/// Window metadata summary returned by [`UiBackend::list_windows`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiWindowSummary {
    pub id: u32,
    pub owner_pid: u64,
    pub title: String,
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
    pub active: bool,
    pub visible: bool,
}

/// Wire-portable semantic node exchanged between `rbus-broker` and `compositor`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiNode {
    pub id: u32,
    pub role: String,
    pub name: String,
    pub text: String,
    pub value: String,
    pub href: String,
    pub focused: bool,
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
    pub actions: Vec<String>,
    pub children: Vec<u32>,
}

/// Wire-portable draw command submitted via `ui.set_scene`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UiSceneCmd {
    FillRect {
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        color: u32,
    },
    Border {
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        color: u32,
    },
    Text {
        x: i32,
        y: i32,
        color: u32,
        text: String,
    },
    TextScaled {
        x: i32,
        y: i32,
        color: u32,
        scale: u8,
        text: String,
    },
    Image {
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        /// Little-endian packed `0xAARRGGBB` `u32` pixel bytes (`w * h * 4` bytes).
        argb_bytes: Vec<u8>,
    },
}

/// Result metrics returned by [`UiBackend::set_scene`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UiSceneResult {
    pub replaced_chars: u64,
    pub blits: u64,
}

/// Result returned by [`UiBackend::poll_event`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiEvent {
    pub has_event: bool,
    pub node_id: u32,
    pub action: String,
    pub arg: String,
}

/// Bounded visual capture metrics returned by [`UiBackend::capture`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UiCapture {
    pub width: u32,
    pub height: u32,
    pub hash: u64,
    pub non_bg_pixels: u32,
    pub distinct_colors: u32,
}

/// Live pointer cursor and VirtIO input telemetry returned by [`UiBackend::cursor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CursorInfo {
    pub x: i32,
    pub y: i32,
    pub left_down: bool,
    pub visible: bool,
    pub input_devices: u64,
    pub events_received: u64,
}

/// Abstract UI compositor backend consumed by [`crate::engine::BrokerEngine`].
///
/// Backed by `CompositorClient` over Ring-3 IPC to `apps/compositor` on guest targets,
/// and by deterministic mocks in host unit tests.
pub trait UiBackend {
    fn info(&mut self) -> Result<UiInfo, UiCallError>;
    fn list_windows(&mut self) -> Result<Vec<UiWindowSummary>, UiCallError>;
    fn open_window(
        &mut self,
        owner_pid: u64,
        title: &str,
        x: i32,
        y: i32,
        w: u32,
        h: u32,
    ) -> Result<u32, UiCallError>;
    fn activate_window(&mut self, window_id: u32) -> Result<(), UiCallError>;
    fn close_window(
        &mut self,
        window_id: u32,
        caller_pid: u64,
        is_admin: bool,
    ) -> Result<(), UiCallError>;
    fn set_scene(
        &mut self,
        window_id: u32,
        caller_pid: u64,
        is_admin: bool,
        nodes: &[UiNode],
        cmds: &[UiSceneCmd],
    ) -> Result<UiSceneResult, UiCallError>;
    fn get_tree(&mut self, window_id: u32) -> Result<Vec<UiNode>, UiCallError>;
    fn dispatch_action(
        &mut self,
        window_id: u32,
        node_id: u32,
        action: &str,
        arg: &str,
    ) -> Result<u64, UiCallError>;
    fn poll_event(
        &mut self,
        window_id: u32,
        caller_pid: u64,
        is_admin: bool,
    ) -> Result<UiEvent, UiCallError>;
    #[allow(clippy::too_many_arguments)]
    fn capture(
        &mut self,
        window_id: u32,
        auth_x: i32,
        auth_y: i32,
        auth_w: u32,
        auth_h: u32,
        x: i32,
        y: i32,
        w: u32,
        h: u32,
    ) -> Result<UiCapture, UiCallError>;
    fn cursor(&mut self) -> Result<CursorInfo, UiCallError>;
    fn resize_window(&mut self, window_id: u32, w: u32, h: u32) -> Result<(u32, u32), UiCallError>;
    fn poll_launch(&mut self) -> Result<Option<String>, UiCallError>;
    fn clipboard_set(&mut self, text: &str) -> Result<u64, UiCallError>;
    fn clipboard_get(&mut self) -> Result<String, UiCallError>;
    #[allow(clippy::too_many_arguments)]
    fn present_surface(
        &mut self,
        window_id: u32,
        caller_pid: u64,
        is_admin: bool,
        width: u32,
        height: u32,
        stride_pixels: u32,
        scale: u32,
        argb_bytes: &[u8],
    ) -> Result<u64, UiCallError>;
    fn keymap(&mut self, layout: Option<&str>) -> Result<String, UiCallError>;
    fn theme(&mut self, mode: Option<&str>) -> Result<(String, u64), UiCallError> {
        let name = match mode {
            None => String::from("dark"),
            Some(s) if s.eq_ignore_ascii_case("dark") => String::from("dark"),
            Some(s) if s.eq_ignore_ascii_case("light") => String::from("light"),
            Some(_) => return Err(UiCallError::new(RBusError::Invalid, "invalid_theme")),
        };
        Ok((name, 0))
    }
    fn notify(&mut self, _title: &str, _body: &str) -> Result<(u64, u64), UiCallError> {
        Ok((1, 1))
    }
    fn set_status_text(&mut self, _text: &str) -> Result<u64, UiCallError> {
        Ok(0)
    }
    fn set_status_text_with_telemetry(
        &mut self,
        text: &str,
        _volume: Option<u8>,
        _ymd: Option<(u16, u8, u8)>,
    ) -> Result<u64, UiCallError> {
        self.set_status_text(text)
    }
    fn screenshot(&mut self) -> Result<(u32, u32, Vec<u8>), UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "ui_unavailable"))
    }
}

/// `compositor` 64-byte IPC wire opcodes (must stay in lockstep with `apps/compositor/src/wire.rs`).
pub const UI_OP_ATTACH_VMO: u64 = 1;
pub const UI_OP_INFO: u64 = 2;
pub const UI_OP_OPEN_WINDOW: u64 = 3;
pub const UI_OP_ACTIVATE_WINDOW: u64 = 4;
pub const UI_OP_CLOSE_WINDOW: u64 = 5;
pub const UI_OP_LIST_WINDOWS: u64 = 6;
pub const UI_OP_SET_SCENE: u64 = 7;
pub const UI_OP_GET_TREE: u64 = 8;
pub const UI_OP_DISPATCH_ACTION: u64 = 9;
pub const UI_OP_POLL_EVENT: u64 = 10;
pub const UI_OP_CAPTURE: u64 = 11;
pub const UI_OP_EXIT: u64 = 12;
pub const UI_OP_CURSOR: u64 = 13;
pub const UI_OP_RESIZE_WINDOW: u64 = 14;
pub const UI_OP_POLL_LAUNCH: u64 = 15;
pub const UI_OP_CLIPBOARD_SET: u64 = 16;
pub const UI_OP_CLIPBOARD_GET: u64 = 17;
pub const UI_OP_PRESENT_SURFACE: u64 = 18;
pub const UI_OP_SET_KEYMAP: u64 = 19;
pub const UI_OP_SET_THEME: u64 = 20;
pub const UI_OP_NOTIFY: u64 = 21;
pub const UI_OP_SET_STATUS: u64 = 22;
pub const UI_OP_SCREENSHOT: u64 = 23;

/// `compositor` wire status codes.
pub const UI_STATUS_OK: u64 = 0;
pub const UI_STATUS_INVALID: u64 = 1;
pub const UI_STATUS_NO_VMO: u64 = 2;
pub const UI_STATUS_BOUNDS: u64 = 3;
pub const UI_STATUS_NOT_FOUND: u64 = 4;
pub const UI_STATUS_UNAUTHORIZED: u64 = 5;
pub const UI_STATUS_OUT_OF_BOUNDS: u64 = 6;
pub const UI_STATUS_FULL: u64 = 7;
pub const UI_STATUS_UNSUPPORTED: u64 = 8;

const CMD_FILL_RECT: u8 = 1;
const CMD_BORDER: u8 = 2;
const CMD_TEXT: u8 = 3;
const CMD_IMAGE: u8 = 4;
const CMD_TEXT_SCALED: u8 = 5;

const WIN_FLAG_ACTIVE: u8 = 1 << 0;
const WIN_FLAG_VISIBLE: u8 = 1 << 1;

const MAX_TITLE_BYTES: usize = 255;
const MAX_NODES: usize = 512;
const MAX_CMDS: usize = 1024;
const MAX_NODE_ACTIONS: usize = 16;
const MAX_NODE_CHILDREN: usize = 256;
const MAX_STR_BYTES: usize = 4096;
const MAX_IMAGE_BYTES: usize = 65_536;

/// Maps a `compositor` wire error status code into a [`UiCallError`].
pub const fn map_ui_status(status: u64) -> UiCallError {
    match status {
        UI_STATUS_INVALID => UiCallError::new(RBusError::Invalid, "invalid"),
        UI_STATUS_NO_VMO => UiCallError::new(RBusError::Io, "no_vmo"),
        UI_STATUS_BOUNDS => UiCallError::new(RBusError::TooLarge, "bounds"),
        UI_STATUS_NOT_FOUND => UiCallError::new(RBusError::NotFound, "not_found"),
        UI_STATUS_UNAUTHORIZED => UiCallError::new(RBusError::Denied, "unauthorized"),
        UI_STATUS_OUT_OF_BOUNDS => UiCallError::new(RBusError::Denied, "out_of_bounds"),
        UI_STATUS_FULL => UiCallError::new(RBusError::Full, "full"),
        UI_STATUS_UNSUPPORTED => UiCallError::new(RBusError::Unsupported, "unsupported"),
        _ => UiCallError::new(RBusError::Io, "ui_error"),
    }
}

/// Maps a `compositor` `UI_OP_CAPTURE` error status code into exact `ADR-0006` capture details.
pub const fn map_capture_status(status: u64) -> UiCallError {
    match status {
        UI_STATUS_UNAUTHORIZED => UiCallError::new(RBusError::Denied, "capture_unauthorized"),
        UI_STATUS_OUT_OF_BOUNDS => UiCallError::new(RBusError::Denied, "capture_out_of_bounds"),
        UI_STATUS_NOT_FOUND => UiCallError::new(RBusError::NotFound, "window_not_found"),
        other => map_ui_status(other),
    }
}

/// Packs two signed 32-bit coordinates `(a, b)` into one `u64` wire word.
pub const fn pack_i32_pair(a: i32, b: i32) -> u64 {
    ((a as u32) as u64) | (((b as u32) as u64) << 32)
}

/// Packs two unsigned 32-bit extents `(a, b)` into one `u64` wire word.
pub const fn pack_u32_pair(a: u32, b: u32) -> u64 {
    (a as u64) | ((b as u64) << 32)
}

/// Encodes `(nodes, cmds)` into `compositor`'s binary `UI_OP_SET_SCENE` VMO payload.
pub fn encode_scene_payload(nodes: &[UiNode], cmds: &[UiSceneCmd]) -> Result<Vec<u8>, UiCallError> {
    if nodes.len() > MAX_NODES || cmds.len() > MAX_CMDS {
        return Err(UiCallError::new(RBusError::TooLarge, "scene_too_large"));
    }
    let mut out = Vec::new();
    out.extend_from_slice(&(nodes.len() as u32).to_le_bytes());
    for node in nodes {
        write_node(&mut out, node)?;
    }
    out.extend_from_slice(&(cmds.len() as u32).to_le_bytes());
    for cmd in cmds {
        match cmd {
            UiSceneCmd::FillRect { x, y, w, h, color } => {
                out.push(CMD_FILL_RECT);
                out.extend_from_slice(&x.to_le_bytes());
                out.extend_from_slice(&y.to_le_bytes());
                out.extend_from_slice(&w.to_le_bytes());
                out.extend_from_slice(&h.to_le_bytes());
                out.extend_from_slice(&color.to_le_bytes());
            }
            UiSceneCmd::Border { x, y, w, h, color } => {
                out.push(CMD_BORDER);
                out.extend_from_slice(&x.to_le_bytes());
                out.extend_from_slice(&y.to_le_bytes());
                out.extend_from_slice(&w.to_le_bytes());
                out.extend_from_slice(&h.to_le_bytes());
                out.extend_from_slice(&color.to_le_bytes());
            }
            UiSceneCmd::Text { x, y, color, text } => {
                out.push(CMD_TEXT);
                out.extend_from_slice(&x.to_le_bytes());
                out.extend_from_slice(&y.to_le_bytes());
                out.extend_from_slice(&color.to_le_bytes());
                write_str(&mut out, text, MAX_STR_BYTES)?;
            }
            UiSceneCmd::TextScaled {
                x,
                y,
                color,
                scale,
                text,
            } => {
                out.push(CMD_TEXT_SCALED);
                out.extend_from_slice(&x.to_le_bytes());
                out.extend_from_slice(&y.to_le_bytes());
                out.extend_from_slice(&color.to_le_bytes());
                out.push((*scale).clamp(1, 3));
                write_str(&mut out, text, MAX_STR_BYTES)?;
            }
            UiSceneCmd::Image {
                x,
                y,
                w,
                h,
                argb_bytes,
            } => {
                let expected = (*w as usize)
                    .checked_mul(*h as usize)
                    .and_then(|px| px.checked_mul(4))
                    .ok_or(UiCallError::new(RBusError::Invalid, "invalid_image"))?;
                if argb_bytes.len() != expected || argb_bytes.len() > MAX_IMAGE_BYTES {
                    return Err(UiCallError::new(RBusError::Invalid, "invalid_image"));
                }
                out.push(CMD_IMAGE);
                out.extend_from_slice(&x.to_le_bytes());
                out.extend_from_slice(&y.to_le_bytes());
                out.extend_from_slice(&w.to_le_bytes());
                out.extend_from_slice(&h.to_le_bytes());
                out.extend_from_slice(&(argb_bytes.len() as u32).to_le_bytes());
                out.extend_from_slice(argb_bytes);
            }
        }
    }
    Ok(out)
}

/// Encodes `(action, arg)` for `UI_OP_DISPATCH_ACTION`.
pub fn encode_action_payload(action: &str, arg: &str) -> Result<Vec<u8>, UiCallError> {
    if action.is_empty() {
        return Err(UiCallError::new(RBusError::Invalid, "missing_action"));
    }
    let mut out = Vec::with_capacity(4 + action.len() + arg.len());
    write_str(&mut out, action, 64)?;
    write_str(&mut out, arg, MAX_STR_BYTES)?;
    Ok(out)
}

/// Decodes `UI_OP_LIST_WINDOWS` binary VMO response bytes.
pub fn decode_windows_payload(bytes: &[u8]) -> Result<Vec<UiWindowSummary>, UiCallError> {
    let mut r = Reader::new(bytes);
    let count = r.read_u32()? as usize;
    if count > 64 {
        return Err(UiCallError::new(RBusError::Io, "ipc_protocol"));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let id = r.read_u32()?;
        let owner_pid = r.read_u64()?;
        let x = r.read_i32()?;
        let y = r.read_i32()?;
        let w = r.read_u32()?;
        let h = r.read_u32()?;
        let flags = r.read_u8()?;
        let title = r.read_str(MAX_TITLE_BYTES)?;
        out.push(UiWindowSummary {
            id,
            owner_pid,
            title,
            x,
            y,
            w,
            h,
            active: (flags & WIN_FLAG_ACTIVE) != 0,
            visible: (flags & WIN_FLAG_VISIBLE) != 0,
        });
    }
    r.finish()?;
    Ok(out)
}

/// Decodes `UI_OP_GET_TREE` binary VMO response bytes.
pub fn decode_tree_payload(bytes: &[u8]) -> Result<Vec<UiNode>, UiCallError> {
    let mut r = Reader::new(bytes);
    let count = r.read_u32()? as usize;
    if count > MAX_NODES {
        return Err(UiCallError::new(RBusError::Io, "ipc_protocol"));
    }
    let mut out = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        let id = r.read_u32()?;
        let role = r.read_str(32)?;
        let name = r.read_str(MAX_STR_BYTES)?;
        let text = r.read_str(MAX_STR_BYTES)?;
        let value = r.read_str(MAX_STR_BYTES)?;
        let href = r.read_str(MAX_STR_BYTES)?;
        let focused = match r.read_u8()? {
            0 => false,
            1 => true,
            _ => return Err(UiCallError::new(RBusError::Io, "ipc_protocol")),
        };
        let x = r.read_i32()?;
        let y = r.read_i32()?;
        let w = r.read_u32()?;
        let h = r.read_u32()?;
        let action_count = usize::from(r.read_u16()?);
        if action_count > MAX_NODE_ACTIONS {
            return Err(UiCallError::new(RBusError::Io, "ipc_protocol"));
        }
        let mut actions = Vec::with_capacity(action_count);
        for _ in 0..action_count {
            actions.push(r.read_str(64)?);
        }
        let child_count = usize::from(r.read_u16()?);
        if child_count > MAX_NODE_CHILDREN {
            return Err(UiCallError::new(RBusError::Io, "ipc_protocol"));
        }
        let mut children = Vec::with_capacity(child_count.min(32));
        for _ in 0..child_count {
            children.push(r.read_u32()?);
        }
        out.push(UiNode {
            id,
            role,
            name,
            text,
            value,
            href,
            focused,
            x,
            y,
            w,
            h,
            actions,
            children,
        });
    }
    r.finish()?;
    Ok(out)
}

/// Decodes `UI_OP_POLL_EVENT` binary VMO response bytes into `(action, arg)`.
pub fn decode_event_payload(bytes: &[u8]) -> Result<(String, String), UiCallError> {
    let mut r = Reader::new(bytes);
    let action = r.read_str(64)?;
    let arg = r.read_str(MAX_STR_BYTES)?;
    r.finish()?;
    Ok((action, arg))
}

fn write_str(out: &mut Vec<u8>, s: &str, max_len: usize) -> Result<(), UiCallError> {
    if s.len() > max_len {
        return Err(UiCallError::new(RBusError::TooLarge, "string_too_large"));
    }
    let len = u16::try_from(s.len())
        .map_err(|_| UiCallError::new(RBusError::TooLarge, "string_too_large"))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn write_node(out: &mut Vec<u8>, node: &UiNode) -> Result<(), UiCallError> {
    if node.actions.len() > MAX_NODE_ACTIONS || node.children.len() > MAX_NODE_CHILDREN {
        return Err(UiCallError::new(RBusError::TooLarge, "node_too_large"));
    }
    out.extend_from_slice(&node.id.to_le_bytes());
    write_str(out, &node.role, 32)?;
    write_str(out, &node.name, MAX_STR_BYTES)?;
    write_str(out, &node.text, MAX_STR_BYTES)?;
    write_str(out, &node.value, MAX_STR_BYTES)?;
    write_str(out, &node.href, MAX_STR_BYTES)?;
    out.push(u8::from(node.focused));
    out.extend_from_slice(&node.x.to_le_bytes());
    out.extend_from_slice(&node.y.to_le_bytes());
    out.extend_from_slice(&node.w.to_le_bytes());
    out.extend_from_slice(&node.h.to_le_bytes());
    out.extend_from_slice(&(node.actions.len() as u16).to_le_bytes());
    for action in &node.actions {
        write_str(out, action, 64)?;
    }
    out.extend_from_slice(&(node.children.len() as u16).to_le_bytes());
    for &child in &node.children {
        out.extend_from_slice(&child.to_le_bytes());
    }
    Ok(())
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], UiCallError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(UiCallError::new(RBusError::Io, "ipc_protocol"))?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or(UiCallError::new(RBusError::Io, "ipc_protocol"))?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, UiCallError> {
        Ok(self.read_exact(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, UiCallError> {
        let s = self.read_exact(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, UiCallError> {
        let s = self.read_exact(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_i32(&mut self) -> Result<i32, UiCallError> {
        let s = self.read_exact(4)?;
        Ok(i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, UiCallError> {
        let s = self.read_exact(8)?;
        Ok(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_str(&mut self, max_len: usize) -> Result<String, UiCallError> {
        let len = usize::from(self.read_u16()?);
        if len > max_len {
            return Err(UiCallError::new(RBusError::Io, "ipc_protocol"));
        }
        let raw = self.read_exact(len)?;
        let s = core::str::from_utf8(raw)
            .map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
        Ok(String::from(s))
    }

    fn finish(self) -> Result<(), UiCallError> {
        if self.pos != self.buf.len() {
            return Err(UiCallError::new(RBusError::Io, "ipc_protocol"));
        }
        Ok(())
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use rustic_sdk::{
        Error as SdkError,
        abi::{ipc as ipc_abi, runtime as rt_abi},
        ipc::{Endpoint, Message},
        runtime,
        vmo::{PAGE_SIZE, RIGHT_MAP, RIGHT_READ, RIGHT_WRITE, Vmo, VmoMapping},
    };

    /// 64 pages = 256 KiB shared VMO split into 64 KiB IN and 192 KiB OUT regions
    /// (supporting full-desktop 1280x800 PNG screenshots over Ring-3 IPC).
    const VMO_PAGES: u64 = 64;
    const VMO_BYTES: usize = (VMO_PAGES as usize) * (PAGE_SIZE as usize);
    const IN_OFF: usize = 0;
    const IN_CAP: usize = 65_536;
    const OUT_OFF: usize = IN_CAP;
    const OUT_CAP: usize = VMO_BYTES - OUT_OFF;

    const CONNECT_TIMEOUT_TICKS: u64 = 300;
    const RPC_TIMEOUT_TICKS: u64 = 1000;
    const EXIT_TIMEOUT_TICKS: u64 = 150;

    /// Ring-3 IPC + 128 KiB shared-VMO client to isolated `apps/compositor`.
    ///
    /// Dropping this client sends `UI_OP_EXIT` to `compositor` (allowing clean
    /// framebuffer/VMO teardown), unmaps/closes the shared VMO, and closes the IPC endpoint.
    pub struct CompositorClient {
        endpoint: Option<Endpoint>,
        vmo: Option<Vmo>,
        mapping: Option<VmoMapping>,
        expected_pid: u64,
        next_corr: u64,
        shut_down: bool,
    }

    impl CompositorClient {
        pub fn connect(channel_token: u64, expected_pid: u64) -> Result<Self, UiCallError> {
            if channel_token == 0 {
                return Err(UiCallError::new(RBusError::Invalid, "invalid_endpoint"));
            }
            let endpoint = Endpoint::from_bootstrap(channel_token);
            let Ok(vmo) = Vmo::create(VMO_PAGES) else {
                let _ = endpoint.close();
                return Err(UiCallError::new(RBusError::Full, "vmo_alloc_failed"));
            };
            let Ok(mapping) = vmo.map(true) else {
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(UiCallError::new(RBusError::Io, "vmo_map_failed"));
            };
            if mapping.len() < VMO_BYTES {
                let _ = mapping.unmap();
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(UiCallError::new(RBusError::Io, "vmo_size_mismatch"));
            }
            let Ok(peer_handle) = vmo.share(&endpoint, RIGHT_READ | RIGHT_WRITE | RIGHT_MAP) else {
                let _ = mapping.unmap();
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(UiCallError::new(RBusError::Io, "vmo_share_failed"));
            };

            let mut client = Self {
                endpoint: Some(endpoint),
                vmo: Some(vmo),
                mapping: Some(mapping),
                expected_pid,
                next_corr: 1,
                shut_down: false,
            };

            let attach = client.rpc(
                [
                    UI_OP_ATTACH_VMO,
                    peer_handle,
                    VMO_BYTES as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                CONNECT_TIMEOUT_TICKS,
            )?;
            if attach[0] != UI_STATUS_OK {
                return Err(map_ui_status(attach[0]));
            }

            let info = client.rpc([UI_OP_INFO, 0, 0, 0, 0, 0, 0, 0], CONNECT_TIMEOUT_TICKS)?;
            if info[0] != UI_STATUS_OK {
                return Err(map_ui_status(info[0]));
            }

            Ok(client)
        }

        fn write_in(&mut self, data: &[u8]) -> Result<(u64, u64), UiCallError> {
            if data.len() > IN_CAP {
                return Err(UiCallError::new(RBusError::TooLarge, "payload_too_large"));
            }
            let buf = self
                .mapping
                .as_mut()
                .and_then(VmoMapping::as_mut_slice)
                .ok_or(UiCallError::new(RBusError::Io, "no_vmo"))?;
            buf[IN_OFF..IN_OFF + data.len()].copy_from_slice(data);
            Ok((IN_OFF as u64, data.len() as u64))
        }

        fn read_out(&self, len: usize) -> Result<Vec<u8>, UiCallError> {
            if len > OUT_CAP {
                return Err(UiCallError::new(RBusError::TooLarge, "bounds"));
            }
            let buf = self
                .mapping
                .as_ref()
                .map(VmoMapping::as_slice)
                .ok_or(UiCallError::new(RBusError::Io, "no_vmo"))?;
            Ok(buf[OUT_OFF..OUT_OFF + len].to_vec())
        }

        fn rpc(&mut self, words: [u64; 8], timeout_ticks: u64) -> Result<[u64; 8], UiCallError> {
            let corr = self.next_corr;
            self.next_corr = corr.wrapping_add(1).max(1);
            let encoded = rt_abi::encode(words);
            let msg = Message::new(corr, &encoded)
                .map_err(|_| UiCallError::new(RBusError::Io, "ipc_encode"))?;
            let endpoint = self
                .endpoint
                .as_ref()
                .ok_or(UiCallError::new(RBusError::Io, "ui_closed"))?;
            let deadline = runtime::clock().saturating_add(timeout_ticks);

            loop {
                match endpoint.send(&msg) {
                    Ok(()) => break,
                    Err(SdkError::Ipc(ipc_abi::Error::WouldBlock)) => {
                        if runtime::clock() >= deadline {
                            return Err(UiCallError::new(RBusError::Io, "timeout"));
                        }
                        runtime::wait_set(&[endpoint.token()], 5)
                            .map_err(|_| UiCallError::new(RBusError::Io, "ui_closed"))?;
                    }
                    Err(_) => return Err(UiCallError::new(RBusError::Io, "ui_closed")),
                }
            }

            loop {
                match endpoint.receive() {
                    Ok(reply) => {
                        if reply.correlation() != corr {
                            return Err(UiCallError::new(RBusError::Io, "ipc_protocol"));
                        }
                        if self.expected_pid != 0 && reply.sender() != self.expected_pid {
                            return Err(UiCallError::new(RBusError::Denied, "ui_sender_mismatch"));
                        }
                        return rt_abi::decode(reply.payload())
                            .map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"));
                    }
                    Err(SdkError::Ipc(ipc_abi::Error::WouldBlock)) => {
                        if runtime::clock() >= deadline {
                            return Err(UiCallError::new(RBusError::Io, "timeout"));
                        }
                        runtime::wait_set(&[endpoint.token()], 10)
                            .map_err(|_| UiCallError::new(RBusError::Io, "ui_closed"))?;
                    }
                    Err(_) => return Err(UiCallError::new(RBusError::Io, "ui_closed")),
                }
            }
        }

        fn cleanup(&mut self) {
            if let Some(mapping) = self.mapping.take() {
                let _ = mapping.unmap();
            }
            if let Some(vmo) = self.vmo.take() {
                let _ = vmo.close();
            }
            if let Some(endpoint) = self.endpoint.take() {
                let _ = endpoint.close();
            }
        }
    }

    impl UiBackend for CompositorClient {
        fn info(&mut self) -> Result<UiInfo, UiCallError> {
            let reply = self.rpc([UI_OP_INFO, 0, 0, 0, 0, 0, 0, 0], RPC_TIMEOUT_TICKS)?;
            if reply[0] != UI_STATUS_OK {
                return Err(map_ui_status(reply[0]));
            }
            let width = u32::try_from(reply[1])
                .map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
            let height = u32::try_from(reply[2])
                .map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
            let bpp = u8::try_from(reply[3])
                .map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
            Ok(UiInfo {
                width,
                height,
                bpp,
                gop: (reply[4] & 1) != 0,
                gpu_accel: (reply[4] & 2) != 0,
                windows: reply[5],
                blits: reply[6],
            })
        }

        fn list_windows(&mut self) -> Result<Vec<UiWindowSummary>, UiCallError> {
            let reply = self.rpc(
                [
                    UI_OP_LIST_WINDOWS,
                    OUT_OFF as u64,
                    OUT_CAP as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != UI_STATUS_OK {
                return Err(map_ui_status(reply[0]));
            }
            let byte_len = usize::try_from(reply[1])
                .map_err(|_| UiCallError::new(RBusError::TooLarge, "bounds"))?;
            let raw = self.read_out(byte_len)?;
            decode_windows_payload(&raw)
        }

        fn open_window(
            &mut self,
            owner_pid: u64,
            title: &str,
            x: i32,
            y: i32,
            w: u32,
            h: u32,
        ) -> Result<u32, UiCallError> {
            let (off, len) = if title.is_empty() {
                (0, 0)
            } else {
                if title.len() > MAX_TITLE_BYTES {
                    return Err(UiCallError::new(RBusError::TooLarge, "title_too_large"));
                }
                self.write_in(title.as_bytes())?
            };
            let reply = self.rpc(
                [
                    UI_OP_OPEN_WINDOW,
                    owner_pid,
                    off,
                    len,
                    pack_i32_pair(x, y),
                    pack_u32_pair(w, h),
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != UI_STATUS_OK {
                return Err(map_ui_status(reply[0]));
            }
            u32::try_from(reply[1]).map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))
        }

        fn activate_window(&mut self, window_id: u32) -> Result<(), UiCallError> {
            let reply = self.rpc(
                [
                    UI_OP_ACTIVATE_WINDOW,
                    u64::from(window_id),
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != UI_STATUS_OK {
                return Err(map_ui_status(reply[0]));
            }
            Ok(())
        }

        fn close_window(
            &mut self,
            window_id: u32,
            caller_pid: u64,
            is_admin: bool,
        ) -> Result<(), UiCallError> {
            let reply = self.rpc(
                [
                    UI_OP_CLOSE_WINDOW,
                    u64::from(window_id),
                    caller_pid,
                    u64::from(is_admin),
                    0,
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != UI_STATUS_OK {
                return Err(map_ui_status(reply[0]));
            }
            Ok(())
        }

        fn set_scene(
            &mut self,
            window_id: u32,
            caller_pid: u64,
            is_admin: bool,
            nodes: &[UiNode],
            cmds: &[UiSceneCmd],
        ) -> Result<UiSceneResult, UiCallError> {
            let encoded = encode_scene_payload(nodes, cmds)?;
            let (off, len) = self.write_in(&encoded)?;
            let reply = self.rpc(
                [
                    UI_OP_SET_SCENE,
                    u64::from(window_id),
                    caller_pid,
                    u64::from(is_admin),
                    off,
                    len,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != UI_STATUS_OK {
                return Err(map_ui_status(reply[0]));
            }
            Ok(UiSceneResult {
                replaced_chars: reply[1],
                blits: reply[2],
            })
        }

        fn get_tree(&mut self, window_id: u32) -> Result<Vec<UiNode>, UiCallError> {
            let reply = self.rpc(
                [
                    UI_OP_GET_TREE,
                    u64::from(window_id),
                    OUT_OFF as u64,
                    OUT_CAP as u64,
                    0,
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != UI_STATUS_OK {
                return Err(map_ui_status(reply[0]));
            }
            let byte_len = usize::try_from(reply[1])
                .map_err(|_| UiCallError::new(RBusError::TooLarge, "bounds"))?;
            let raw = self.read_out(byte_len)?;
            decode_tree_payload(&raw)
        }

        fn dispatch_action(
            &mut self,
            window_id: u32,
            node_id: u32,
            action: &str,
            arg: &str,
        ) -> Result<u64, UiCallError> {
            let encoded = encode_action_payload(action, arg)?;
            let (off, len) = self.write_in(&encoded)?;
            let reply = self.rpc(
                [
                    UI_OP_DISPATCH_ACTION,
                    u64::from(window_id),
                    u64::from(node_id),
                    off,
                    len,
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != UI_STATUS_OK {
                return Err(map_ui_status(reply[0]));
            }
            Ok(reply[1])
        }

        fn poll_event(
            &mut self,
            window_id: u32,
            caller_pid: u64,
            is_admin: bool,
        ) -> Result<UiEvent, UiCallError> {
            let reply = self.rpc(
                [
                    UI_OP_POLL_EVENT,
                    u64::from(window_id),
                    caller_pid,
                    u64::from(is_admin),
                    OUT_OFF as u64,
                    OUT_CAP as u64,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != UI_STATUS_OK {
                return Err(map_ui_status(reply[0]));
            }
            if reply[1] == 0 {
                return Ok(UiEvent {
                    has_event: false,
                    node_id: 0,
                    action: String::new(),
                    arg: String::new(),
                });
            }
            let node_id = u32::try_from(reply[2])
                .map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
            let byte_len = usize::try_from(reply[3])
                .map_err(|_| UiCallError::new(RBusError::TooLarge, "bounds"))?;
            let raw = self.read_out(byte_len)?;
            let (action, arg) = decode_event_payload(&raw)?;
            Ok(UiEvent {
                has_event: true,
                node_id,
                action,
                arg,
            })
        }

        fn capture(
            &mut self,
            window_id: u32,
            auth_x: i32,
            auth_y: i32,
            auth_w: u32,
            auth_h: u32,
            x: i32,
            y: i32,
            w: u32,
            h: u32,
        ) -> Result<UiCapture, UiCallError> {
            let reply = self.rpc(
                [
                    UI_OP_CAPTURE,
                    u64::from(window_id),
                    pack_i32_pair(auth_x, auth_y),
                    pack_u32_pair(auth_w, auth_h),
                    pack_i32_pair(x, y),
                    pack_u32_pair(w, h),
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != UI_STATUS_OK {
                return Err(map_capture_status(reply[0]));
            }
            let non_bg_pixels = u32::try_from(reply[2])
                .map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
            let distinct_colors = u32::try_from(reply[3])
                .map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
            let width = u32::try_from(reply[4])
                .map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
            let height = u32::try_from(reply[5])
                .map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
            Ok(UiCapture {
                width,
                height,
                hash: reply[1],
                non_bg_pixels,
                distinct_colors,
            })
        }

        fn cursor(&mut self) -> Result<CursorInfo, UiCallError> {
            let reply = self.rpc([UI_OP_CURSOR, 0, 0, 0, 0, 0, 0, 0], RPC_TIMEOUT_TICKS)?;
            if reply[0] != UI_STATUS_OK {
                return Err(map_ui_status(reply[0]));
            }
            let x = i32::try_from(reply[1])
                .map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
            let y = i32::try_from(reply[2])
                .map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
            let flags = reply[3];
            Ok(CursorInfo {
                x,
                y,
                left_down: (flags & (1 << 0)) != 0,
                visible: (flags & (1 << 1)) != 0,
                input_devices: reply[4],
                events_received: reply[5],
            })
        }

        fn resize_window(
            &mut self,
            window_id: u32,
            w: u32,
            h: u32,
        ) -> Result<(u32, u32), UiCallError> {
            let reply = self.rpc(
                [
                    UI_OP_RESIZE_WINDOW,
                    u64::from(window_id),
                    pack_u32_pair(w, h),
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != UI_STATUS_OK {
                return Err(map_ui_status(reply[0]));
            }
            let actual_w = u32::try_from(reply[1])
                .map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
            let actual_h = u32::try_from(reply[2])
                .map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
            Ok((actual_w, actual_h))
        }

        fn poll_launch(&mut self) -> Result<Option<String>, UiCallError> {
            let reply = self.rpc(
                [
                    UI_OP_POLL_LAUNCH,
                    OUT_OFF as u64,
                    OUT_CAP as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != UI_STATUS_OK {
                return Err(map_ui_status(reply[0]));
            }
            if reply[2] == 0 {
                return Ok(None);
            }
            let byte_len = usize::try_from(reply[1])
                .map_err(|_| UiCallError::new(RBusError::TooLarge, "bounds"))?;
            let raw = self.read_out(byte_len)?;
            let app = core::str::from_utf8(&raw)
                .map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
            Ok(Some(String::from(app)))
        }

        fn clipboard_set(&mut self, text: &str) -> Result<u64, UiCallError> {
            let bytes = text.as_bytes();
            if bytes.len() > IN_CAP {
                return Err(UiCallError::new(RBusError::TooLarge, "bounds"));
            }
            if !bytes.is_empty() {
                self.write_in(bytes)?;
            }
            let reply = self.rpc(
                [
                    UI_OP_CLIPBOARD_SET,
                    IN_OFF as u64,
                    bytes.len() as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != UI_STATUS_OK {
                return Err(map_ui_status(reply[0]));
            }
            Ok(reply[1])
        }

        fn clipboard_get(&mut self) -> Result<String, UiCallError> {
            let reply = self.rpc(
                [
                    UI_OP_CLIPBOARD_GET,
                    OUT_OFF as u64,
                    OUT_CAP as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != UI_STATUS_OK {
                return Err(map_ui_status(reply[0]));
            }
            let byte_len = usize::try_from(reply[1])
                .map_err(|_| UiCallError::new(RBusError::TooLarge, "bounds"))?;
            if byte_len == 0 {
                return Ok(String::new());
            }
            let raw = self.read_out(byte_len)?;
            let text = core::str::from_utf8(&raw)
                .map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
            Ok(String::from(text))
        }

        fn present_surface(
            &mut self,
            window_id: u32,
            caller_pid: u64,
            is_admin: bool,
            width: u32,
            height: u32,
            stride_pixels: u32,
            scale: u32,
            argb_bytes: &[u8],
        ) -> Result<u64, UiCallError> {
            let (off, len) = self.write_in(argb_bytes)?;
            let reply = self.rpc(
                [
                    UI_OP_PRESENT_SURFACE,
                    u64::from(window_id),
                    caller_pid,
                    u64::from(is_admin),
                    off,
                    len,
                    pack_u32_pair(width, height),
                    pack_u32_pair(stride_pixels, if scale <= 1 { 0 } else { scale.min(4) }),
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != UI_STATUS_OK {
                return Err(map_ui_status(reply[0]));
            }
            Ok(reply[2])
        }

        fn keymap(&mut self, layout: Option<&str>) -> Result<String, UiCallError> {
            let mode = match layout {
                None => 0,
                Some(s) if s.eq_ignore_ascii_case("us") => 1,
                Some(s) if s.eq_ignore_ascii_case("es") => 2,
                Some(_) => return Err(UiCallError::new(RBusError::Invalid, "invalid_keymap")),
            };
            let reply = self.rpc(
                [UI_OP_SET_KEYMAP, mode, 0, 0, 0, 0, 0, 0],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != UI_STATUS_OK {
                return Err(map_ui_status(reply[0]));
            }
            match reply[1] {
                1 => Ok(String::from("us")),
                2 => Ok(String::from("es")),
                _ => Err(UiCallError::new(RBusError::Io, "ipc_protocol")),
            }
        }

        fn theme(&mut self, mode: Option<&str>) -> Result<(String, u64), UiCallError> {
            let code = match mode {
                None => 0,
                Some(s) if s.eq_ignore_ascii_case("dark") => 1,
                Some(s) if s.eq_ignore_ascii_case("light") => 2,
                Some(_) => return Err(UiCallError::new(RBusError::Invalid, "invalid_theme")),
            };
            let reply = self.rpc([UI_OP_SET_THEME, code, 0, 0, 0, 0, 0, 0], RPC_TIMEOUT_TICKS)?;
            if reply[0] != UI_STATUS_OK {
                return Err(map_ui_status(reply[0]));
            }
            let name = match reply[1] {
                1 => String::from("dark"),
                2 => String::from("light"),
                _ => return Err(UiCallError::new(RBusError::Io, "ipc_protocol")),
            };
            Ok((name, reply[2]))
        }

        fn notify(&mut self, title: &str, body: &str) -> Result<(u64, u64), UiCallError> {
            let (in_off, in_len) = if !title.is_empty() || !body.is_empty() {
                let mut payload = Vec::with_capacity(title.len() + 1 + body.len());
                payload.extend_from_slice(title.as_bytes());
                payload.push(b'\n');
                payload.extend_from_slice(body.as_bytes());
                if payload.len() > 512 {
                    return Err(UiCallError::new(RBusError::TooLarge, "notify_too_large"));
                }
                self.write_in(&payload)?
            } else {
                (0, 0)
            };
            let reply = self.rpc(
                [UI_OP_NOTIFY, in_off, in_len, 0, 0, 0, 0, 0],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != UI_STATUS_OK {
                return Err(map_ui_status(reply[0]));
            }
            Ok((reply[1], reply[2]))
        }

        fn set_status_text(&mut self, text: &str) -> Result<u64, UiCallError> {
            self.set_status_text_with_telemetry(text, None, None)
        }

        fn set_status_text_with_telemetry(
            &mut self,
            text: &str,
            volume: Option<u8>,
            ymd: Option<(u16, u8, u8)>,
        ) -> Result<u64, UiCallError> {
            let (in_off, in_len) = if !text.is_empty() {
                if text.len() > 128 {
                    return Err(UiCallError::new(RBusError::TooLarge, "status_too_large"));
                }
                self.write_in(text.as_bytes())?
            } else {
                (0, 0)
            };
            let volume_tagged = volume.map_or(0, |v| 0x8000_0000u64 | u64::from(v.min(100)));
            let packed_ymd = ymd.map_or(0, |(y, m, d)| {
                (u64::from(y) << 16) | (u64::from(m) << 8) | u64::from(d)
            });
            let reply = self.rpc(
                [
                    UI_OP_SET_STATUS,
                    in_off,
                    in_len,
                    volume_tagged,
                    packed_ymd,
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != UI_STATUS_OK {
                return Err(map_ui_status(reply[0]));
            }
            Ok(reply[2])
        }

        fn screenshot(&mut self) -> Result<(u32, u32, Vec<u8>), UiCallError> {
            let reply = self.rpc(
                [
                    UI_OP_SCREENSHOT,
                    OUT_OFF as u64,
                    OUT_CAP as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != UI_STATUS_OK {
                return Err(map_ui_status(reply[0]));
            }
            let width = reply[1] as u32;
            let height = reply[2] as u32;
            let png_len = usize::try_from(reply[3])
                .map_err(|_| UiCallError::new(RBusError::TooLarge, "bounds"))?;
            let png = self.read_out(png_len)?;
            Ok((width, height, png))
        }
    }

    impl Drop for CompositorClient {
        fn drop(&mut self) {
            if !self.shut_down && self.endpoint.is_some() {
                self.shut_down = true;
                let _ = self.rpc([UI_OP_EXIT, 0, 0, 0, 0, 0, 0, 0], EXIT_TIMEOUT_TICKS);
            }
            self.cleanup();
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::CompositorClient;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn ui_wire_helpers_and_status_mappings_match_compositor() {
        assert_eq!(
            map_capture_status(UI_STATUS_UNAUTHORIZED),
            UiCallError::new(RBusError::Denied, "capture_unauthorized")
        );
        assert_eq!(
            map_capture_status(UI_STATUS_OUT_OF_BOUNDS),
            UiCallError::new(RBusError::Denied, "capture_out_of_bounds")
        );
        assert_eq!(
            map_ui_status(UI_STATUS_NOT_FOUND),
            UiCallError::new(RBusError::NotFound, "not_found")
        );

        let node = UiNode {
            id: 3,
            role: String::from("button"),
            name: String::from("Send"),
            text: String::from("Enviar ¡España!"),
            value: String::new(),
            href: String::new(),
            focused: true,
            x: 10,
            y: 20,
            w: 80,
            h: 24,
            actions: vec![String::from("click")],
            children: vec![],
        };
        let encoded = encode_scene_payload(
            core::slice::from_ref(&node),
            &[UiSceneCmd::Text {
                x: 4,
                y: 8,
                color: 0xFF10_2030,
                text: String::from("日本語"),
            }],
        )
        .unwrap();
        // Leading node list portion decodes cleanly via decode_tree_payload when sliced.
        let mut tree_only = Vec::new();
        tree_only.extend_from_slice(&1u32.to_le_bytes());
        write_node(&mut tree_only, &node).unwrap();
        assert_eq!(decode_tree_payload(&tree_only), Ok(vec![node]));
        assert!(encoded.len() > tree_only.len());

        let act = encode_action_payload("set_value", "hola").unwrap();
        assert_eq!(
            decode_event_payload(&act),
            Ok((String::from("set_value"), String::from("hola")))
        );
    }
}
