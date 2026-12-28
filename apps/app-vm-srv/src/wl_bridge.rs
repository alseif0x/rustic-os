// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` `WL-BRIDGE v1` binary protocol codec,
//! resyncing `virtio-vsock` stream parser, and seamless Aurora Forge host window manager (`M102`).
//!
//! Wire format (little-endian, matching `tools/app_domain/wayland_bridge/` byte-for-byte):
//! - `magic[4] = b"RWLB"` (`0x52, 0x57, 0x4C, 0x42`)
//! - `version: u16 = 1`, `opcode: u16`, `surface_id: u32`, `payload_len: u32` (`<= 65536`)
//! - `payload[payload_len]`, `crc32: u32` (IEEE 802.3 poly `0xEDB88320` over `[magic..end_of_payload]`)

use alloc::{format, string::String, vec::Vec};

pub use rustic_driver_vm_srv::app_ctrl::crc32;

pub const WL_BRIDGE_MAGIC: [u8; 4] = *b"RWLB";
pub const WL_BRIDGE_VERSION: u16 = 1;
pub const WL_BRIDGE_HDR_LEN: usize = 16;
pub const WL_BRIDGE_CRC_LEN: usize = 4;
pub const WL_BRIDGE_MIN_FRAME_LEN: usize = WL_BRIDGE_HDR_LEN + WL_BRIDGE_CRC_LEN;
pub const MAX_WL_BRIDGE_PAYLOAD: usize = 65_536;
pub const MAX_WL_BRIDGE_STREAM_BUF: usize = 131_072;
pub const WLB_TILE_HDR_LEN: usize = 20;
pub const MAX_SEAMLESS_WINDOWS: usize = 16;

// Guest -> Host opcodes
pub const WLB_OP_HELLO: u16 = 0x0001;
pub const WLB_OP_SURFACE_CREATE: u16 = 0x0010;
pub const WLB_OP_SURFACE_META: u16 = 0x0011;
pub const WLB_OP_SURFACE_DESTROY: u16 = 0x0012;
pub const WLB_OP_SURFACE_TILE: u16 = 0x0013;
pub const WLB_OP_CLIPBOARD_SET: u16 = 0x0014;

// Host -> Guest opcodes
pub const WLB_OP_CONFIGURE: u16 = 0x0020;
pub const WLB_OP_CLOSE_REQ: u16 = 0x0021;
pub const WLB_OP_POINTER: u16 = 0x0022;
pub const WLB_OP_KEY: u16 = 0x0023;
pub const WLB_OP_CLIPBOARD_SYNC: u16 = 0x0024;
pub const WLB_OP_FRAME_DONE: u16 = 0x0025;

// Tile / Configure / Pointer / Modifier flags
pub const WLB_TILE_RESET: u32 = 1 << 0;
pub const WLB_TILE_COMMIT: u32 = 1 << 1;
pub const WLB_CONFIGURE_ACTIVATED: u32 = 1 << 0;
pub const WLB_CONFIGURE_MAXIMIZED: u32 = 1 << 1;
pub const WLB_CONFIGURE_RESIZING: u32 = 1 << 2;
pub const WLB_PTR_ENTER: u32 = 1;
pub const WLB_PTR_LEAVE: u32 = 2;
pub const WLB_PTR_MOTION: u32 = 3;
pub const WLB_PTR_BUTTON: u32 = 4;
pub const WLB_PTR_AXIS: u32 = 5;
pub const LINUX_BTN_LEFT: u32 = 0x110;
pub const LINUX_BTN_RIGHT: u32 = 0x111;
pub const LINUX_BTN_MIDDLE: u32 = 0x112;
pub const WLB_MOD_SHIFT: u32 = 1 << 0;
pub const WLB_MOD_CTRL: u32 = 1 << 2;
pub const WLB_MOD_ALT: u32 = 1 << 3;

const CHROME_PAD_W: u32 = 2;
const CHROME_PAD_H: u32 = 35;
const MIN_CLIENT_W: u32 = 160;
const MIN_CLIENT_H: u32 = 100;
const WORK_AREA_TOP_RESERVE: u32 = 32;
const WORK_AREA_BOTTOM_RESERVE: u32 = 52;
const MAX_EVENTS_PER_POLL_WINDOW: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WlBridgeError {
    TooShort,
    BadMagic,
    UnsupportedVersion(u16),
    PayloadTooLarge(u32),
    TruncatedPayload,
    CrcMismatch { expected: u32, actual: u32 },
    UnknownOpcode(u16),
    InvalidPayload,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WlBridgeRawFrame {
    pub opcode: u16,
    pub surface_id: u32,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WlSurfaceCreate {
    pub width: u32,
    pub height: u32,
    pub title: String,
    pub app_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WlSurfaceMeta {
    pub title: String,
    pub app_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WlSurfaceTile {
    pub dst_x: u32,
    pub dst_y: u32,
    pub width: u32,
    pub height: u32,
    pub flags: u32,
    pub argb: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WlConfigure {
    pub width: u32,
    pub height: u32,
    pub flags: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WlPointerEvent {
    pub kind: u32,
    pub x: i32,
    pub y: i32,
    pub button: u32,
    pub state: u32,
    pub axis_v: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WlKeyEvent {
    pub linux_keycode: u32,
    pub state: u32,
    pub mods_depressed: u32,
    pub utf8_codepoint: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WlBridgeMsg {
    Hello(String),
    SurfaceCreate(WlSurfaceCreate),
    SurfaceMeta(WlSurfaceMeta),
    SurfaceDestroy,
    SurfaceTile(WlSurfaceTile),
    ClipboardSet(String),
    Configure(WlConfigure),
    CloseReq,
    Pointer(WlPointerEvent),
    Key(WlKeyEvent),
    ClipboardSync(String),
    FrameDone { timestamp_ms: u32 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WlBridgeFrame {
    pub surface_id: u32,
    pub msg: WlBridgeMsg,
}

fn rd_u16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn rd_u32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn rd_i32(b: &[u8], o: usize) -> Option<i32> {
    Some(i32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

fn decode_str_pair(
    b: &[u8],
    off: usize,
    tlen: usize,
    alen: usize,
) -> Result<(String, String), WlBridgeError> {
    let mid = off.checked_add(tlen).ok_or(WlBridgeError::InvalidPayload)?;
    let end = mid.checked_add(alen).ok_or(WlBridgeError::InvalidPayload)?;
    if end != b.len() {
        return Err(WlBridgeError::InvalidPayload);
    }
    let title = core::str::from_utf8(&b[off..mid]).map_err(|_| WlBridgeError::InvalidPayload)?;
    let app_id = core::str::from_utf8(&b[mid..end]).map_err(|_| WlBridgeError::InvalidPayload)?;
    Ok((String::from(title), String::from(app_id)))
}

/// Encodes `(opcode, surface_id, payload)` into a CRC-32-protected `WL-BRIDGE v1` frame.
pub fn encode_raw_frame(
    opcode: u16,
    surface_id: u32,
    payload: &[u8],
) -> Result<Vec<u8>, WlBridgeError> {
    if payload.len() > MAX_WL_BRIDGE_PAYLOAD {
        return Err(WlBridgeError::PayloadTooLarge(payload.len() as u32));
    }
    let mut out = Vec::with_capacity(WL_BRIDGE_MIN_FRAME_LEN + payload.len());
    out.extend_from_slice(&WL_BRIDGE_MAGIC);
    out.extend_from_slice(&WL_BRIDGE_VERSION.to_le_bytes());
    out.extend_from_slice(&opcode.to_le_bytes());
    out.extend_from_slice(&surface_id.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&crc32(&out).to_le_bytes());
    Ok(out)
}

/// Validates and decodes one raw `WL-BRIDGE v1` frame starting at `bytes[0]`.
pub fn decode_raw_frame(bytes: &[u8]) -> Result<WlBridgeRawFrame, WlBridgeError> {
    if bytes.len() < WL_BRIDGE_MIN_FRAME_LEN {
        return Err(WlBridgeError::TooShort);
    }
    if bytes[0..4] != WL_BRIDGE_MAGIC {
        return Err(WlBridgeError::BadMagic);
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version != WL_BRIDGE_VERSION {
        return Err(WlBridgeError::UnsupportedVersion(version));
    }
    let opcode = u16::from_le_bytes([bytes[6], bytes[7]]);
    let surface_id = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let plen_u32 = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let plen = plen_u32 as usize;
    if plen > MAX_WL_BRIDGE_PAYLOAD {
        return Err(WlBridgeError::PayloadTooLarge(plen_u32));
    }
    let crc_off = WL_BRIDGE_HDR_LEN + plen;
    if bytes.len() < crc_off + WL_BRIDGE_CRC_LEN {
        return Err(WlBridgeError::TruncatedPayload);
    }
    let actual = crc32(&bytes[..crc_off]);
    let expected = u32::from_le_bytes(bytes[crc_off..crc_off + 4].try_into().unwrap());
    if actual != expected {
        return Err(WlBridgeError::CrcMismatch { expected, actual });
    }
    Ok(WlBridgeRawFrame {
        opcode,
        surface_id,
        payload: bytes[WL_BRIDGE_HDR_LEN..crc_off].to_vec(),
    })
}

/// Encodes a typed `(surface_id, msg)` into a CRC-32-protected `WL-BRIDGE v1` frame.
pub fn encode_frame(surface_id: u32, msg: &WlBridgeMsg) -> Result<Vec<u8>, WlBridgeError> {
    use WlBridgeMsg as M;
    match msg {
        M::Hello(text) => encode_raw_frame(WLB_OP_HELLO, surface_id, text.as_bytes()),
        M::SurfaceCreate(c) => {
            let tlen = u16::try_from(c.title.len()).map_err(|_| WlBridgeError::InvalidPayload)?;
            let alen = u16::try_from(c.app_id.len()).map_err(|_| WlBridgeError::InvalidPayload)?;
            let mut p = Vec::with_capacity(12 + c.title.len() + c.app_id.len());
            p.extend_from_slice(&c.width.to_le_bytes());
            p.extend_from_slice(&c.height.to_le_bytes());
            p.extend_from_slice(&tlen.to_le_bytes());
            p.extend_from_slice(&alen.to_le_bytes());
            p.extend_from_slice(c.title.as_bytes());
            p.extend_from_slice(c.app_id.as_bytes());
            encode_raw_frame(WLB_OP_SURFACE_CREATE, surface_id, &p)
        }
        M::SurfaceMeta(m) => {
            let tlen = u16::try_from(m.title.len()).map_err(|_| WlBridgeError::InvalidPayload)?;
            let alen = u16::try_from(m.app_id.len()).map_err(|_| WlBridgeError::InvalidPayload)?;
            let mut p = Vec::with_capacity(4 + m.title.len() + m.app_id.len());
            p.extend_from_slice(&tlen.to_le_bytes());
            p.extend_from_slice(&alen.to_le_bytes());
            p.extend_from_slice(m.title.as_bytes());
            p.extend_from_slice(m.app_id.as_bytes());
            encode_raw_frame(WLB_OP_SURFACE_META, surface_id, &p)
        }
        M::SurfaceDestroy => encode_raw_frame(WLB_OP_SURFACE_DESTROY, surface_id, &[]),
        M::SurfaceTile(t) => {
            let expected = (t.width as usize)
                .checked_mul(t.height as usize)
                .and_then(|px| px.checked_mul(4))
                .ok_or(WlBridgeError::InvalidPayload)?;
            if t.width == 0 || t.height == 0 || t.argb.len() != expected {
                return Err(WlBridgeError::InvalidPayload);
            }
            let total = WLB_TILE_HDR_LEN
                .checked_add(expected)
                .ok_or(WlBridgeError::InvalidPayload)?;
            if total > MAX_WL_BRIDGE_PAYLOAD {
                return Err(WlBridgeError::PayloadTooLarge(total as u32));
            }
            let mut p = Vec::with_capacity(total);
            for w in [t.dst_x, t.dst_y, t.width, t.height, t.flags] {
                p.extend_from_slice(&w.to_le_bytes());
            }
            p.extend_from_slice(&t.argb);
            encode_raw_frame(WLB_OP_SURFACE_TILE, surface_id, &p)
        }
        M::ClipboardSet(text) => {
            encode_raw_frame(WLB_OP_CLIPBOARD_SET, surface_id, text.as_bytes())
        }
        M::Configure(cfg) => {
            let mut p = [0u8; 12];
            p[0..4].copy_from_slice(&cfg.width.to_le_bytes());
            p[4..8].copy_from_slice(&cfg.height.to_le_bytes());
            p[8..12].copy_from_slice(&cfg.flags.to_le_bytes());
            encode_raw_frame(WLB_OP_CONFIGURE, surface_id, &p)
        }
        M::CloseReq => encode_raw_frame(WLB_OP_CLOSE_REQ, surface_id, &[]),
        M::Pointer(ev) => {
            let mut p = [0u8; 24];
            p[0..4].copy_from_slice(&ev.kind.to_le_bytes());
            p[4..8].copy_from_slice(&ev.x.to_le_bytes());
            p[8..12].copy_from_slice(&ev.y.to_le_bytes());
            p[12..16].copy_from_slice(&ev.button.to_le_bytes());
            p[16..20].copy_from_slice(&ev.state.to_le_bytes());
            p[20..24].copy_from_slice(&ev.axis_v.to_le_bytes());
            encode_raw_frame(WLB_OP_POINTER, surface_id, &p)
        }
        M::Key(ev) => {
            let mut p = [0u8; 16];
            p[0..4].copy_from_slice(&ev.linux_keycode.to_le_bytes());
            p[4..8].copy_from_slice(&ev.state.to_le_bytes());
            p[8..12].copy_from_slice(&ev.mods_depressed.to_le_bytes());
            p[12..16].copy_from_slice(&ev.utf8_codepoint.to_le_bytes());
            encode_raw_frame(WLB_OP_KEY, surface_id, &p)
        }
        M::ClipboardSync(text) => {
            encode_raw_frame(WLB_OP_CLIPBOARD_SYNC, surface_id, text.as_bytes())
        }
        M::FrameDone { timestamp_ms } => {
            encode_raw_frame(WLB_OP_FRAME_DONE, surface_id, &timestamp_ms.to_le_bytes())
        }
    }
}

/// Decodes a validated `WL-BRIDGE v1` wire buffer into a typed [`WlBridgeFrame`].
pub fn decode_frame(bytes: &[u8]) -> Result<WlBridgeFrame, WlBridgeError> {
    let raw = decode_raw_frame(bytes)?;
    Ok(WlBridgeFrame {
        surface_id: raw.surface_id,
        msg: decode_msg(raw.opcode, &raw.payload)?,
    })
}

fn decode_msg(opcode: u16, p: &[u8]) -> Result<WlBridgeMsg, WlBridgeError> {
    use WlBridgeError::InvalidPayload as Inv;
    use WlBridgeMsg as M;
    let utf8 = || core::str::from_utf8(p).map_err(|_| Inv);
    match opcode {
        WLB_OP_HELLO => Ok(M::Hello(String::from(utf8()?))),
        WLB_OP_SURFACE_CREATE => {
            let width = rd_u32(p, 0).ok_or(Inv)?;
            let height = rd_u32(p, 4).ok_or(Inv)?;
            let tlen = usize::from(rd_u16(p, 8).ok_or(Inv)?);
            let alen = usize::from(rd_u16(p, 10).ok_or(Inv)?);
            let (title, app_id) = decode_str_pair(p, 12, tlen, alen)?;
            Ok(M::SurfaceCreate(WlSurfaceCreate {
                width,
                height,
                title,
                app_id,
            }))
        }
        WLB_OP_SURFACE_META => {
            let tlen = usize::from(rd_u16(p, 0).ok_or(Inv)?);
            let alen = usize::from(rd_u16(p, 2).ok_or(Inv)?);
            let (title, app_id) = decode_str_pair(p, 4, tlen, alen)?;
            Ok(M::SurfaceMeta(WlSurfaceMeta { title, app_id }))
        }
        WLB_OP_SURFACE_DESTROY => p.is_empty().then_some(M::SurfaceDestroy).ok_or(Inv),
        WLB_OP_SURFACE_TILE => {
            let (dst_x, dst_y, width, height, flags) = (
                rd_u32(p, 0).ok_or(Inv)?,
                rd_u32(p, 4).ok_or(Inv)?,
                rd_u32(p, 8).ok_or(Inv)?,
                rd_u32(p, 12).ok_or(Inv)?,
                rd_u32(p, 16).ok_or(Inv)?,
            );
            let expected = (width as usize)
                .checked_mul(height as usize)
                .and_then(|px| px.checked_mul(4))
                .ok_or(Inv)?;
            if width == 0
                || height == 0
                || WLB_TILE_HDR_LEN.saturating_add(expected) > MAX_WL_BRIDGE_PAYLOAD
                || p.len() != WLB_TILE_HDR_LEN + expected
            {
                return Err(Inv);
            }
            Ok(M::SurfaceTile(WlSurfaceTile {
                dst_x,
                dst_y,
                width,
                height,
                flags,
                argb: p[WLB_TILE_HDR_LEN..].to_vec(),
            }))
        }
        WLB_OP_CLIPBOARD_SET => Ok(M::ClipboardSet(String::from(utf8()?))),
        WLB_OP_CONFIGURE if p.len() == 12 => Ok(M::Configure(WlConfigure {
            width: rd_u32(p, 0).ok_or(Inv)?,
            height: rd_u32(p, 4).ok_or(Inv)?,
            flags: rd_u32(p, 8).ok_or(Inv)?,
        })),
        WLB_OP_CLOSE_REQ => p.is_empty().then_some(M::CloseReq).ok_or(Inv),
        WLB_OP_POINTER if p.len() == 24 => Ok(M::Pointer(WlPointerEvent {
            kind: rd_u32(p, 0).ok_or(Inv)?,
            x: rd_i32(p, 4).ok_or(Inv)?,
            y: rd_i32(p, 8).ok_or(Inv)?,
            button: rd_u32(p, 12).ok_or(Inv)?,
            state: rd_u32(p, 16).ok_or(Inv)?,
            axis_v: rd_i32(p, 20).ok_or(Inv)?,
        })),
        WLB_OP_KEY if p.len() == 16 => Ok(M::Key(WlKeyEvent {
            linux_keycode: rd_u32(p, 0).ok_or(Inv)?,
            state: rd_u32(p, 4).ok_or(Inv)?,
            mods_depressed: rd_u32(p, 8).ok_or(Inv)?,
            utf8_codepoint: rd_u32(p, 12).ok_or(Inv)?,
        })),
        WLB_OP_CLIPBOARD_SYNC => Ok(M::ClipboardSync(String::from(utf8()?))),
        WLB_OP_FRAME_DONE if p.len() == 4 => Ok(M::FrameDone {
            timestamp_ms: rd_u32(p, 0).ok_or(Inv)?,
        }),
        WLB_OP_CONFIGURE | WLB_OP_POINTER | WLB_OP_KEY | WLB_OP_FRAME_DONE => Err(Inv),
        other => Err(WlBridgeError::UnknownOpcode(other)),
    }
}

/// Bounded resyncing streaming parser for `WL-BRIDGE v1` frames over `virtio-vsock`.
#[derive(Clone, Debug, Default)]
pub struct WlBridgeStream {
    buf: Vec<u8>,
}

impl WlBridgeStream {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) {
        if bytes.len() >= MAX_WL_BRIDGE_STREAM_BUF {
            self.buf = bytes[bytes.len() - MAX_WL_BRIDGE_STREAM_BUF..].to_vec();
            return;
        }
        let excess = self
            .buf
            .len()
            .saturating_add(bytes.len())
            .saturating_sub(MAX_WL_BRIDGE_STREAM_BUF);
        self.buf.drain(..excess);
        self.buf.extend_from_slice(bytes);
    }

    pub fn pop_raw_frame(&mut self) -> Option<WlBridgeRawFrame> {
        loop {
            let Some(pos) = self.buf.windows(4).position(|w| w == WL_BRIDGE_MAGIC) else {
                let keep = (1..4)
                    .rev()
                    .find(|&n| self.buf.ends_with(&WL_BRIDGE_MAGIC[..n]))
                    .unwrap_or(0);
                self.buf.drain(..self.buf.len().saturating_sub(keep));
                return None;
            };
            self.buf.drain(..pos);
            if self.buf.len() < WL_BRIDGE_HDR_LEN {
                return None;
            }
            let version = u16::from_le_bytes([self.buf[4], self.buf[5]]);
            let plen = u32::from_le_bytes([self.buf[12], self.buf[13], self.buf[14], self.buf[15]])
                as usize;
            if version != WL_BRIDGE_VERSION || plen > MAX_WL_BRIDGE_PAYLOAD {
                self.buf.drain(..1);
                continue;
            }
            let total = WL_BRIDGE_HDR_LEN + plen + WL_BRIDGE_CRC_LEN;
            if self.buf.len() < total {
                return None;
            }
            if let Ok(frame) = decode_raw_frame(&self.buf[..total]) {
                self.buf.drain(..total);
                return Some(frame);
            }
            self.buf.drain(..1);
        }
    }

    pub fn pop_frame(&mut self) -> Option<WlBridgeFrame> {
        while let Some(raw) = self.pop_raw_frame() {
            if let Ok(msg) = decode_msg(raw.opcode, &raw.payload) {
                return Some(WlBridgeFrame {
                    surface_id: raw.surface_id,
                    msg,
                });
            }
        }
        None
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostUiEvent {
    pub action: String,
    pub arg: String,
}

/// Host compositor & clipboard bus abstraction for [`WaylandHostState`].
pub trait HostUiBus {
    fn desktop_bounds(&mut self) -> (u32, u32);
    fn open_window(
        &mut self,
        title: &str,
        x: i32,
        y: i32,
        w: u32,
        h: u32,
    ) -> Result<u32, &'static str>;
    fn set_canvas_scene(
        &mut self,
        window_id: u32,
        title: &str,
        client_w: u32,
        client_h: u32,
    ) -> Result<(), &'static str>;
    #[allow(clippy::too_many_arguments)]
    fn present_surface_rect(
        &mut self,
        window_id: u32,
        dst_x: u32,
        dst_y: u32,
        width: u32,
        height: u32,
        argb: &[u8],
        reset: bool,
        commit: bool,
    ) -> Result<u64, &'static str>;
    fn close_window(&mut self, window_id: u32) -> Result<(), &'static str>;
    fn poll_event(&mut self, window_id: u32) -> Result<Option<HostUiEvent>, &'static str>;
    fn clipboard_set(&mut self, text: &str) -> Result<(), &'static str>;
    fn now_ms(&mut self) -> u32;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeamlessWindow {
    pub guest_surface_id: u32,
    pub host_window_id: u32,
    pub title: String,
    pub app_id: String,
    pub client_w: u32,
    pub client_h: u32,
    pub pointer_entered: bool,
    pub last_x: i32,
    pub last_y: i32,
}

/// Stateful host-side `WL-BRIDGE v1` coordinator owning up to [`MAX_SEAMLESS_WINDOWS`] windows.
#[derive(Clone, Debug, Default)]
pub struct WaylandHostState {
    pub wayland_ready: bool,
    pub guest_hello: String,
    windows: Vec<SeamlessWindow>,
    next_cascade: u32,
    last_clipboard: String,
    pub tiles_presented: u64,
    pub frames_committed: u64,
    pub rejected_surfaces: u64,
}

impl WaylandHostState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn windows(&self) -> &[SeamlessWindow] {
        &self.windows
    }

    pub fn window_for_surface(&self, surface_id: u32) -> Option<&SeamlessWindow> {
        self.windows
            .iter()
            .find(|w| w.guest_surface_id == surface_id)
    }

    pub fn handle_guest_frame(
        &mut self,
        frame: WlBridgeFrame,
        bus: &mut impl HostUiBus,
        out_frames: &mut Vec<Vec<u8>>,
    ) {
        let sid = frame.surface_id;
        match frame.msg {
            WlBridgeMsg::Hello(info) => {
                self.guest_hello = info;
                self.wayland_ready = true;
            }
            WlBridgeMsg::SurfaceCreate(req) => {
                self.handle_surface_create(sid, req, bus, out_frames)
            }
            WlBridgeMsg::SurfaceMeta(meta) => {
                if let Some(win) = self.windows.iter_mut().find(|w| w.guest_surface_id == sid) {
                    if !meta.title.is_empty() {
                        win.title = meta.title;
                    }
                    if !meta.app_id.is_empty() {
                        win.app_id = meta.app_id;
                    }
                    let label = display_title(&win.title, &win.app_id, sid);
                    let _ = bus.set_canvas_scene(
                        win.host_window_id,
                        &label,
                        win.client_w,
                        win.client_h,
                    );
                }
            }
            WlBridgeMsg::SurfaceDestroy => {
                if let Some(pos) = self.windows.iter().position(|w| w.guest_surface_id == sid) {
                    let removed = self.windows.swap_remove(pos);
                    let _ = bus.close_window(removed.host_window_id);
                }
            }
            WlBridgeMsg::SurfaceTile(tile) => {
                let Some(win) = self.windows.iter().find(|w| w.guest_surface_id == sid) else {
                    return;
                };
                let reset = (tile.flags & WLB_TILE_RESET) != 0;
                let commit = (tile.flags & WLB_TILE_COMMIT) != 0;
                if bus
                    .present_surface_rect(
                        win.host_window_id,
                        tile.dst_x,
                        tile.dst_y,
                        tile.width,
                        tile.height,
                        &tile.argb,
                        reset,
                        commit,
                    )
                    .is_ok()
                {
                    self.tiles_presented = self.tiles_presented.saturating_add(1);
                    if commit {
                        self.frames_committed = self.frames_committed.saturating_add(1);
                        let ts = bus.now_ms();
                        push_msg(
                            sid,
                            &WlBridgeMsg::FrameDone { timestamp_ms: ts },
                            out_frames,
                        );
                    }
                }
            }
            WlBridgeMsg::ClipboardSet(text) if text != self.last_clipboard => {
                self.last_clipboard = text.clone();
                let _ = bus.clipboard_set(&text);
            }
            _ => {}
        }
    }

    fn handle_surface_create(
        &mut self,
        sid: u32,
        req: WlSurfaceCreate,
        bus: &mut impl HostUiBus,
        out_frames: &mut Vec<Vec<u8>>,
    ) {
        if sid == 0 {
            self.rejected_surfaces = self.rejected_surfaces.saturating_add(1);
            return;
        }
        if let Some(win) = self.windows.iter_mut().find(|w| w.guest_surface_id == sid) {
            if !req.title.is_empty() {
                win.title = req.title;
            }
            if !req.app_id.is_empty() {
                win.app_id = req.app_id;
            }
            let label = display_title(&win.title, &win.app_id, sid);
            let _ = bus.set_canvas_scene(win.host_window_id, &label, win.client_w, win.client_h);
            push_cfg(sid, win.client_w, win.client_h, out_frames);
            return;
        }
        if self.windows.len() >= MAX_SEAMLESS_WINDOWS {
            self.rejected_surfaces = self.rejected_surfaces.saturating_add(1);
            return;
        }
        let (desk_w, desk_h) = bus.desktop_bounds();
        let max_outer_w = desk_w.saturating_sub(16).max(MIN_CLIENT_W + CHROME_PAD_W);
        let max_outer_h = desk_h
            .saturating_sub(WORK_AREA_TOP_RESERVE + WORK_AREA_BOTTOM_RESERVE)
            .max(MIN_CLIENT_H + CHROME_PAD_H);
        let client_w = (if req.width == 0 { 800 } else { req.width })
            .clamp(MIN_CLIENT_W, max_outer_w.saturating_sub(CHROME_PAD_W));
        let client_h = (if req.height == 0 { 600 } else { req.height })
            .clamp(MIN_CLIENT_H, max_outer_h.saturating_sub(CHROME_PAD_H));
        let (outer_w, outer_h) = (client_w + CHROME_PAD_W, client_h + CHROME_PAD_H);

        let slot = self.next_cascade % 8;
        self.next_cascade = self.next_cascade.wrapping_add(1);
        let x = (48 + slot * 28).min(desk_w.saturating_sub(outer_w)) as i32;
        let max_y = desk_h
            .saturating_sub(WORK_AREA_BOTTOM_RESERVE)
            .saturating_sub(outer_h);
        let y =
            (WORK_AREA_TOP_RESERVE + 12 + slot * 24).min(max_y.max(WORK_AREA_TOP_RESERVE)) as i32;

        let title = display_title(&req.title, &req.app_id, sid);
        let Ok(host_window_id) = bus.open_window(&title, x, y, outer_w, outer_h) else {
            self.rejected_surfaces = self.rejected_surfaces.saturating_add(1);
            return;
        };
        let _ = bus.set_canvas_scene(host_window_id, &title, client_w, client_h);
        self.windows.push(SeamlessWindow {
            guest_surface_id: sid,
            host_window_id,
            title: req.title,
            app_id: req.app_id,
            client_w,
            client_h,
            pointer_entered: false,
            last_x: 0,
            last_y: 0,
        });
        push_cfg(sid, client_w, client_h, out_frames);
    }

    pub fn sync_host_clipboard(&mut self, text: &str, out_frames: &mut Vec<Vec<u8>>) {
        if text.len() <= MAX_WL_BRIDGE_PAYLOAD && text != self.last_clipboard {
            self.last_clipboard = String::from(text);
            push_msg(
                0,
                &WlBridgeMsg::ClipboardSync(String::from(text)),
                out_frames,
            );
        }
    }

    pub fn poll_host_events(&mut self, bus: &mut impl HostUiBus, out_frames: &mut Vec<Vec<u8>>) {
        let mut closed = Vec::new();
        for win in &mut self.windows {
            for _ in 0..MAX_EVENTS_PER_POLL_WINDOW {
                let Ok(Some(ev)) = bus.poll_event(win.host_window_id) else {
                    break;
                };
                let sid = win.guest_surface_id;
                match ev.action.as_str() {
                    "click" => emit_click(win, &ev.arg, LINUX_BTN_LEFT, out_frames),
                    "context_menu" => emit_click(win, &ev.arg, LINUX_BTN_RIGHT, out_frames),
                    "drag" => {
                        let (x, y) = parse_xy(&ev.arg).unwrap_or((win.last_x, win.last_y));
                        emit_pointer_move(win, x, y, out_frames);
                    }
                    "scroll" => {
                        let delta = ev.arg.trim().parse::<i32>().unwrap_or(0);
                        if delta != 0 {
                            let ev = WlPointerEvent {
                                kind: WLB_PTR_AXIS,
                                x: win.last_x,
                                y: win.last_y,
                                button: 0,
                                state: 0,
                                axis_v: delta,
                            };
                            push_msg(sid, &WlBridgeMsg::Pointer(ev), out_frames);
                        }
                    }
                    "key" => {
                        if let Some((kc, mods, cp)) = map_key_arg(&ev.arg) {
                            push_key_tap(sid, kc, mods, cp, out_frames);
                        }
                    }
                    "shortcut" => {
                        if let Some((kc, mods, cp)) = map_shortcut_arg(&ev.arg) {
                            push_key_tap(sid, kc, mods, cp, out_frames);
                        }
                    }
                    "clipboard_copy" => push_key_tap(sid, 46, WLB_MOD_CTRL, 'c' as u32, out_frames),
                    "clipboard_cut" => push_key_tap(sid, 45, WLB_MOD_CTRL, 'x' as u32, out_frames),
                    "clipboard_paste" => {
                        if !ev.arg.is_empty() && ev.arg.len() <= MAX_WL_BRIDGE_PAYLOAD {
                            self.last_clipboard = ev.arg.clone();
                            push_msg(0, &WlBridgeMsg::ClipboardSync(ev.arg), out_frames);
                        }
                        push_key_tap(sid, 47, WLB_MOD_CTRL, 'v' as u32, out_frames);
                    }
                    "resize" => {
                        if let Some((w, h)) = parse_dims(&ev.arg)
                            && w > 0
                            && h > 0
                        {
                            win.client_w = w;
                            win.client_h = h;
                            let label = display_title(&win.title, &win.app_id, sid);
                            let _ = bus.set_canvas_scene(win.host_window_id, &label, w, h);
                            push_cfg(sid, w, h, out_frames);
                        }
                    }
                    "close" => {
                        push_msg(sid, &WlBridgeMsg::CloseReq, out_frames);
                        closed.push(sid);
                        break;
                    }
                    _ => {}
                }
            }
        }
        if !closed.is_empty() {
            self.windows
                .retain(|w| !closed.contains(&w.guest_surface_id));
        }
    }

    pub fn close_all(&mut self, bus: &mut impl HostUiBus) {
        for win in self.windows.drain(..) {
            let _ = bus.close_window(win.host_window_id);
        }
        self.wayland_ready = false;
    }
}

fn display_title(title: &str, app_id: &str, sid: u32) -> String {
    if !title.is_empty() {
        String::from(title)
    } else if !app_id.is_empty() {
        String::from(app_id)
    } else {
        format!("Linux App #{sid}")
    }
}

fn push_msg(sid: u32, msg: &WlBridgeMsg, out: &mut Vec<Vec<u8>>) {
    if let Ok(raw) = encode_frame(sid, msg) {
        out.push(raw);
    }
}

fn push_cfg(sid: u32, width: u32, height: u32, out: &mut Vec<Vec<u8>>) {
    let cfg = WlConfigure {
        width,
        height,
        flags: WLB_CONFIGURE_ACTIVATED,
    };
    push_msg(sid, &WlBridgeMsg::Configure(cfg), out);
}

fn emit_pointer_move(win: &mut SeamlessWindow, x: i32, y: i32, out: &mut Vec<Vec<u8>>) {
    let mk = |kind| {
        WlBridgeMsg::Pointer(WlPointerEvent {
            kind,
            x,
            y,
            button: 0,
            state: 0,
            axis_v: 0,
        })
    };
    if !win.pointer_entered {
        win.pointer_entered = true;
        push_msg(win.guest_surface_id, &mk(WLB_PTR_ENTER), out);
    }
    win.last_x = x;
    win.last_y = y;
    push_msg(win.guest_surface_id, &mk(WLB_PTR_MOTION), out);
}

fn emit_click(win: &mut SeamlessWindow, arg: &str, button: u32, out: &mut Vec<Vec<u8>>) {
    let (x, y) = parse_xy(arg).unwrap_or((win.last_x, win.last_y));
    emit_pointer_move(win, x, y, out);
    for state in [1u32, 0u32] {
        let ev = WlPointerEvent {
            kind: WLB_PTR_BUTTON,
            x,
            y,
            button,
            state,
            axis_v: 0,
        };
        push_msg(win.guest_surface_id, &WlBridgeMsg::Pointer(ev), out);
    }
}

fn push_key_tap(sid: u32, kc: u32, mods: u32, cp: u32, out: &mut Vec<Vec<u8>>) {
    for state in [1u32, 0u32] {
        let ev = WlKeyEvent {
            linux_keycode: kc,
            state,
            mods_depressed: mods,
            utf8_codepoint: cp,
        };
        push_msg(sid, &WlBridgeMsg::Key(ev), out);
    }
}

fn parse_xy(arg: &str) -> Option<(i32, i32)> {
    let mut parts = arg.split(',');
    Some((
        parts.next()?.trim().parse().ok()?,
        parts.next()?.trim().parse().ok()?,
    ))
}

fn parse_dims(arg: &str) -> Option<(u32, u32)> {
    let (ws, hs) = arg.split_once('x')?;
    Some((ws.trim().parse().ok()?, hs.trim().parse().ok()?))
}

/// Maps an Aurora Forge semantic `key` argument to `(linux_evdev_keycode, mods_depressed, codepoint)`.
pub fn map_key_arg(arg: &str) -> Option<(u32, u32, u32)> {
    let (mods, key) = match arg.strip_prefix("Shift+") {
        Some(rest) => (WLB_MOD_SHIFT, rest),
        None => (0u32, arg),
    };
    let named = match key {
        "Escape" => Some((1, 0)),
        "Backspace" => Some((14, 0x08)),
        "Tab" => Some((15, 0x09)),
        "Enter" => Some((28, 0x0D)),
        "Home" => Some((102, 0)),
        "Up" => Some((103, 0)),
        "PageUp" => Some((104, 0)),
        "Left" => Some((105, 0)),
        "Right" => Some((106, 0)),
        "End" => Some((107, 0)),
        "Down" => Some((108, 0)),
        "PageDown" => Some((109, 0)),
        "Delete" => Some((111, 0x7F)),
        _ => None,
    };
    if let Some((kc, cp)) = named {
        return Some((kc, mods, cp));
    }
    let mut chars = key.chars();
    let ch = chars.next()?;
    if chars.next().is_some() {
        return None;
    }
    let (kc, shift) = char_to_linux_keycode(ch);
    Some((kc, mods | if shift { WLB_MOD_SHIFT } else { 0 }, ch as u32))
}

fn map_shortcut_arg(arg: &str) -> Option<(u32, u32, u32)> {
    let ch = arg
        .strip_prefix("ctrl+")?
        .chars()
        .next()?
        .to_ascii_lowercase();
    let (kc, _) = char_to_linux_keycode(ch);
    Some((kc, WLB_MOD_CTRL, ch as u32))
}

const US_LO: &[u8] = b"1234567890-=qwertyuiop[]asdfghjkl;'`\\zxcvbnm,./ ";
const US_HI: &[u8] = b"!@#$%^&*()_+QWERTYUIOP{}ASDFGHJKL:\"~|ZXCVBNM<>? ";
const US_KC: &[u8] = &[
    2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 30, 31,
    32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 57,
];

fn char_to_linux_keycode(ch: char) -> (u32, bool) {
    if !ch.is_ascii() {
        return (0, false);
    }
    let b = ch as u8;
    if let Some(i) = US_LO.iter().position(|&c| c == b) {
        return (u32::from(US_KC[i]), false);
    }
    if let Some(i) = US_HI.iter().position(|&c| c == b) {
        return (u32::from(US_KC[i]), true);
    }
    (0, false)
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest_bus {
    use super::*;
    use alloc::vec;
    use rustic_sdk::rbus::{CallRequest, RBusClient, Value as V};

    type R<T> = Result<T, &'static str>;
    fn ks(k: &str, v: &str) -> (String, V) {
        (String::from(k), V::Str(String::from(v)))
    }
    fn ku(k: &str, v: u64) -> (String, V) {
        (String::from(k), V::U64(v))
    }
    fn kb(k: &str, v: bool) -> (String, V) {
        (String::from(k), V::Bool(v))
    }

    pub struct RBusHostUiBus<'a> {
        rbus: &'a mut RBusClient,
        cached_desktop: Option<(u32, u32)>,
    }

    impl<'a> RBusHostUiBus<'a> {
        pub fn new(rbus: &'a mut RBusClient) -> Self {
            Self {
                rbus,
                cached_desktop: None,
            }
        }

        fn call(&mut self, svc: &str, act: &str, res: &str, args: Vec<(String, V)>) -> R<V> {
            let req = CallRequest {
                service: String::from(svc),
                action: String::from(act),
                resource: String::from(res),
                args,
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = self.rbus.call(&req).map_err(|_| "rbus_io")?;
            if resp.status.is_ok() {
                Ok(resp.payload)
            } else {
                Err("rbus_denied")
            }
        }

        fn call_win(&mut self, wid: u32, act: &str, mut extra: Vec<(String, V)>) -> R<V> {
            extra.insert(0, ku("window_id", u64::from(wid)));
            self.call("ui", act, &format!("ui:window:{wid}"), extra)
        }
    }

    impl HostUiBus for RBusHostUiBus<'_> {
        fn desktop_bounds(&mut self) -> (u32, u32) {
            if let Some(d) = self.cached_desktop {
                return d;
            }
            let d = self
                .call("ui", "info", "service:ui", Vec::new())
                .map_or((1280, 720), |val| {
                    let w = match val.get("width") {
                        Some(V::U64(n)) if *n >= 640 => *n as u32,
                        _ => 1280,
                    };
                    let h = match val.get("height") {
                        Some(V::U64(n)) if *n >= 480 => *n as u32,
                        _ => 720,
                    };
                    (w, h)
                });
            self.cached_desktop = Some(d);
            d
        }

        fn open_window(&mut self, title: &str, x: i32, y: i32, w: u32, h: u32) -> R<u32> {
            let args = vec![
                ks("title", title),
                ku("x", x.max(0) as u64),
                ku("y", y.max(0) as u64),
                ku("w", u64::from(w)),
                ku("h", u64::from(h)),
            ];
            match self
                .call("ui", "open", "service:ui", args)?
                .get("window_id")
            {
                Some(V::U64(id)) => u32::try_from(*id).map_err(|_| "bad_window_id"),
                _ => Err("missing_window_id"),
            }
        }

        fn set_canvas_scene(&mut self, wid: u32, title: &str, cw: u32, ch: u32) -> R<()> {
            let acts = vec![
                V::Str(String::from("click")),
                V::Str(String::from("drag")),
                V::Str(String::from("key")),
            ];
            let node = V::Map(vec![
                ku("id", 1),
                ks("role", "document"),
                ks("name", title),
                ku("x", 0),
                ku("y", 0),
                ku("w", u64::from(cw)),
                ku("h", u64::from(ch)),
                kb("focused", true),
                (String::from("actions"), V::List(acts)),
            ]);
            let extra = vec![
                (String::from("nodes"), V::List(vec![node])),
                (String::from("cmds"), V::List(Vec::new())),
            ];
            self.call_win(wid, "set_scene", extra).map(|_| ())
        }

        fn present_surface_rect(
            &mut self,
            wid: u32,
            dx: u32,
            dy: u32,
            w: u32,
            h: u32,
            argb: &[u8],
            reset: bool,
            commit: bool,
        ) -> R<u64> {
            let extra = vec![
                ku("dst_x", u64::from(dx)),
                ku("dst_y", u64::from(dy)),
                ku("width", u64::from(w)),
                ku("height", u64::from(h)),
                (String::from("argb"), V::Bytes(argb.to_vec())),
                kb("reset", reset),
                kb("commit", commit),
            ];
            let p = self.call_win(wid, "present_surface_rect", extra)?;
            Ok(match p.get("blits") {
                Some(V::U64(b)) => *b,
                _ => 0,
            })
        }

        fn close_window(&mut self, wid: u32) -> R<()> {
            self.call_win(wid, "close", Vec::new()).map(|_| ())
        }

        fn poll_event(&mut self, wid: u32) -> R<Option<HostUiEvent>> {
            let p = self.call_win(wid, "poll_event", Vec::new())?;
            if !matches!(p.get("has_event"), Some(V::Bool(true))) {
                return Ok(None);
            }
            let gs = |k| match p.get(k) {
                Some(V::Str(s)) => s.clone(),
                _ => String::new(),
            };
            Ok(Some(HostUiEvent {
                action: gs("action"),
                arg: gs("arg"),
            }))
        }

        fn clipboard_set(&mut self, text: &str) -> R<()> {
            let _ = self.call("ui", "clipboard_set", "service:ui", vec![ks("text", text)]);
            let args = vec![ks("text", text), ks("direction", "guest_to_host")];
            let _ = self.call("apps", "clipboard", "service:apps", args);
            Ok(())
        }

        fn now_ms(&mut self) -> u32 {
            (rustic_sdk::runtime::time_monotonic_ns() / 1_000_000) as u32
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest_bus::RBusHostUiBus;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{
        collections::{BTreeMap, VecDeque},
        vec,
    };

    type TileLog = (u32, u32, u32, u32, u32, bool, bool, usize);

    #[derive(Default)]
    struct MockHostUiBus {
        next_win: u32,
        opened: Vec<(u32, String, u32, u32)>,
        tiles: Vec<TileLog>,
        closed: Vec<u32>,
        clipboards: Vec<String>,
        events: BTreeMap<u32, VecDeque<HostUiEvent>>,
        clock_ms: u32,
        blits: u64,
    }

    type R<T> = Result<T, &'static str>;

    impl HostUiBus for MockHostUiBus {
        fn desktop_bounds(&mut self) -> (u32, u32) {
            (1280, 720)
        }
        fn open_window(&mut self, title: &str, _: i32, _: i32, w: u32, h: u32) -> R<u32> {
            self.next_win += 1;
            self.opened.push((self.next_win, String::from(title), w, h));
            Ok(self.next_win)
        }
        fn set_canvas_scene(&mut self, _: u32, _: &str, _: u32, _: u32) -> R<()> {
            Ok(())
        }
        fn present_surface_rect(
            &mut self,
            wid: u32,
            dx: u32,
            dy: u32,
            w: u32,
            h: u32,
            argb: &[u8],
            reset: bool,
            commit: bool,
        ) -> R<u64> {
            if commit {
                self.blits += 1;
            }
            self.tiles
                .push((wid, dx, dy, w, h, reset, commit, argb.len()));
            Ok(self.blits)
        }
        fn close_window(&mut self, wid: u32) -> R<()> {
            self.closed.push(wid);
            Ok(())
        }
        fn poll_event(&mut self, wid: u32) -> R<Option<HostUiEvent>> {
            Ok(self.events.get_mut(&wid).and_then(VecDeque::pop_front))
        }
        fn clipboard_set(&mut self, text: &str) -> R<()> {
            self.clipboards.push(String::from(text));
            Ok(())
        }
        fn now_ms(&mut self) -> u32 {
            self.clock_ms += 16;
            self.clock_ms
        }
    }

    fn mk_tile(dx: u32, dy: u32, w: u32, h: u32, flags: u32, b: u8) -> WlBridgeMsg {
        WlBridgeMsg::SurfaceTile(WlSurfaceTile {
            dst_x: dx,
            dst_y: dy,
            width: w,
            height: h,
            flags,
            argb: vec![b; (w * h * 4) as usize],
        })
    }

    fn mk_create(w: u32, h: u32, title: &str, app: &str) -> WlBridgeMsg {
        WlBridgeMsg::SurfaceCreate(WlSurfaceCreate {
            width: w,
            height: h,
            title: String::from(title),
            app_id: String::from(app),
        })
    }

    #[test]
    fn wl_bridge_v1_wire_crc_parity_all_opcodes_and_resync() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        let s = String::from;
        let cases = [
            (0u32, WlBridgeMsg::Hello(s("proto=wl-bridge-v1\n"))),
            (1, mk_create(800, 600, "Firefox ESR", "firefox-esr")),
            (
                1,
                WlBridgeMsg::SurfaceMeta(WlSurfaceMeta {
                    title: s("RusticOS - Firefox"),
                    app_id: s("firefox-esr"),
                }),
            ),
            (
                1,
                mk_tile(16, 24, 2, 2, WLB_TILE_RESET | WLB_TILE_COMMIT, 0x77),
            ),
            (0, WlBridgeMsg::ClipboardSet(s("guest clip"))),
            (
                1,
                WlBridgeMsg::Configure(WlConfigure {
                    width: 800,
                    height: 600,
                    flags: WLB_CONFIGURE_ACTIVATED,
                }),
            ),
            (1, WlBridgeMsg::CloseReq),
            (
                1,
                WlBridgeMsg::Pointer(WlPointerEvent {
                    kind: WLB_PTR_BUTTON,
                    x: 42,
                    y: 77,
                    button: LINUX_BTN_LEFT,
                    state: 1,
                    axis_v: 0,
                }),
            ),
            (
                1,
                WlBridgeMsg::Key(WlKeyEvent {
                    linux_keycode: 30,
                    state: 1,
                    mods_depressed: WLB_MOD_SHIFT,
                    utf8_codepoint: 'A' as u32,
                }),
            ),
            (0, WlBridgeMsg::ClipboardSync(s("host clip"))),
            (1, WlBridgeMsg::FrameDone { timestamp_ms: 1234 }),
            (1, WlBridgeMsg::SurfaceDestroy),
        ];
        for (sid, msg) in &cases {
            let wire = encode_frame(*sid, msg).expect("encode");
            assert_eq!(&wire[0..4], b"RWLB");
            assert_eq!(
                decode_frame(&wire),
                Ok(WlBridgeFrame {
                    surface_id: *sid,
                    msg: msg.clone()
                })
            );
        }

        let mut bad_crc = encode_frame(1, &WlBridgeMsg::CloseReq).unwrap();
        *bad_crc.last_mut().unwrap() ^= 0x5A;
        assert!(matches!(
            decode_frame(&bad_crc),
            Err(WlBridgeError::CrcMismatch { .. })
        ));
        let mut bad_magic = encode_frame(1, &WlBridgeMsg::CloseReq).unwrap();
        bad_magic[0] = b'X';
        assert_eq!(decode_frame(&bad_magic), Err(WlBridgeError::BadMagic));
        let mut bad_ver = encode_frame(1, &WlBridgeMsg::CloseReq).unwrap();
        bad_ver[4] = 2;
        assert_eq!(
            decode_frame(&bad_ver),
            Err(WlBridgeError::UnsupportedVersion(2))
        );
        assert!(matches!(
            encode_frame(1, &mk_tile(0, 0, 128, 128, WLB_TILE_COMMIT, 0)),
            Err(WlBridgeError::PayloadTooLarge(_))
        ));

        let f1 = encode_frame(7, &WlBridgeMsg::CloseReq).unwrap();
        let f2 = encode_frame(7, &WlBridgeMsg::FrameDone { timestamp_ms: 99 }).unwrap();
        let mut blob = b"junk RWL".to_vec();
        for part in [&bad_crc[..], &f1[..], b"noise", &f2[..]] {
            blob.extend_from_slice(part);
        }
        let (mut stream, mut decoded) = (WlBridgeStream::new(), Vec::new());
        for chunk in blob.chunks(5) {
            stream.push_bytes(chunk);
            while let Some(fr) = stream.pop_frame() {
                decoded.push(fr);
            }
        }
        assert_eq!((decoded.len(), stream.buffered_len()), (2, 0));
        assert_eq!(decoded[0].msg, WlBridgeMsg::CloseReq);
        assert_eq!(decoded[1].msg, WlBridgeMsg::FrameDone { timestamp_ms: 99 });
    }

    #[test]
    fn host_state_bridges_multi_tile_1to1_present_input_resize_close_and_window_cap() {
        let (mut state, mut bus, mut out) = (
            WaylandHostState::new(),
            MockHostUiBus::default(),
            Vec::new(),
        );
        let fr = |surface_id, msg| WlBridgeFrame { surface_id, msg };

        state.handle_guest_frame(
            fr(0, WlBridgeMsg::Hello(String::from("v1"))),
            &mut bus,
            &mut out,
        );
        state.handle_guest_frame(
            fr(10, mk_create(640, 480, "Firefox", "firefox-esr")),
            &mut bus,
            &mut out,
        );
        assert!(state.wayland_ready);
        assert_eq!(
            bus.opened[0],
            (
                1,
                String::from("Firefox"),
                640 + CHROME_PAD_W,
                480 + CHROME_PAD_H
            )
        );
        let want_cfg = WlConfigure {
            width: 640,
            height: 480,
            flags: WLB_CONFIGURE_ACTIVATED,
        };
        assert_eq!(
            decode_frame(&out.remove(0)).unwrap().msg,
            WlBridgeMsg::Configure(want_cfg)
        );

        state.handle_guest_frame(
            fr(10, mk_tile(0, 0, 4, 4, WLB_TILE_RESET, 0xAA)),
            &mut bus,
            &mut out,
        );
        assert!(out.is_empty() && bus.blits == 0);
        state.handle_guest_frame(
            fr(10, mk_tile(100, 50, 8, 2, WLB_TILE_COMMIT, 0xBB)),
            &mut bus,
            &mut out,
        );
        assert_eq!((bus.tiles.len(), bus.blits), (2, 1));
        assert_eq!(
            decode_frame(&out.remove(0)).unwrap().msg,
            WlBridgeMsg::FrameDone { timestamp_ms: 16 }
        );

        state.handle_guest_frame(
            fr(0, WlBridgeMsg::ClipboardSet(String::from("from-ff"))),
            &mut bus,
            &mut out,
        );
        assert_eq!(bus.clipboards, ["from-ff"]);

        let q = bus.events.entry(1).or_default();
        for (a, v) in [
            ("click", "120,85"),
            ("scroll", "-3"),
            ("key", "A"),
            ("resize", "900x520"),
            ("close", ""),
        ] {
            q.push_back(HostUiEvent {
                action: String::from(a),
                arg: String::from(v),
            });
        }
        state.poll_host_events(&mut bus, &mut out);
        let dec: Vec<WlBridgeFrame> = out.iter().map(|b| decode_frame(b).unwrap()).collect();
        assert_eq!(dec.len(), 9);
        assert!(matches!(
            dec[0].msg,
            WlBridgeMsg::Pointer(WlPointerEvent {
                kind: WLB_PTR_ENTER,
                x: 120,
                y: 85,
                ..
            })
        ));
        assert!(matches!(
            dec[2].msg,
            WlBridgeMsg::Pointer(WlPointerEvent {
                kind: WLB_PTR_BUTTON,
                button: LINUX_BTN_LEFT,
                state: 1,
                ..
            })
        ));
        assert!(matches!(
            dec[4].msg,
            WlBridgeMsg::Pointer(WlPointerEvent {
                kind: WLB_PTR_AXIS,
                axis_v: -3,
                ..
            })
        ));
        let want_k = WlKeyEvent {
            linux_keycode: 30,
            state: 1,
            mods_depressed: WLB_MOD_SHIFT,
            utf8_codepoint: 65,
        };
        assert_eq!(dec[5].msg, WlBridgeMsg::Key(want_k));
        let want_r = WlConfigure {
            width: 900,
            height: 520,
            flags: WLB_CONFIGURE_ACTIVATED,
        };
        assert_eq!(dec[7].msg, WlBridgeMsg::Configure(want_r));
        assert_eq!(dec[8].msg, WlBridgeMsg::CloseReq);
        assert!(state.windows().is_empty());

        out.clear();
        for sid in 1..=(MAX_SEAMLESS_WINDOWS as u32 + 3) {
            state.handle_guest_frame(
                fr(sid, mk_create(320, 240, &format!("Win {sid}"), "app")),
                &mut bus,
                &mut out,
            );
        }
        assert_eq!(
            (state.windows().len(), state.rejected_surfaces),
            (MAX_SEAMLESS_WINDOWS, 3)
        );
        state.close_all(&mut bus);
        assert!(state.windows().is_empty() && bus.closed.len() == MAX_SEAMLESS_WINDOWS);
    }
}
