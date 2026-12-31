// SPDX-License-Identifier: Apache-2.0
//! 64-byte `[u64; 8]` IPC control-frame codec and bounded shared-VMO payload codecs
//! for `apps/compositor` (`rustic-compositor`).

pub mod ext;
pub mod trusted;
pub mod v5_scene;
pub mod v6_scene;
pub use ext::*;
pub use trusted::*;
pub use v5_scene::*;
pub use v6_scene::*;

use alloc::string::String;
use alloc::vec::Vec;

use rustic_sdk::abi::runtime;
use rustic_ui::{Color, Rect, Role, SemanticNode, SemanticTree, WindowId, WindowSummary};

/// IPC wire opcodes for `compositor` (must stay in lockstep with `apps/rbus-broker/src/ui_client.rs`).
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
pub const UI_OP_SET_DISPLAY_MODE: u64 = 24;

/// IPC reply status codes (word 0 of reply payload).
pub const UI_STATUS_OK: u64 = 0;
pub const UI_STATUS_INVALID: u64 = 1;
pub const UI_STATUS_NO_VMO: u64 = 2;
pub const UI_STATUS_BOUNDS: u64 = 3;
pub const UI_STATUS_NOT_FOUND: u64 = 4;
pub const UI_STATUS_UNAUTHORIZED: u64 = 5;
pub const UI_STATUS_OUT_OF_BOUNDS: u64 = 6;
pub const UI_STATUS_FULL: u64 = 7;
pub const UI_STATUS_UNSUPPORTED: u64 = 8;
pub const UI_STATUS_DENIED: u64 = 9;

/// Scene draw-command discriminants in the shared VMO binary payload.
pub const CMD_FILL_RECT: u8 = 1;
pub const CMD_BORDER: u8 = 2;
pub const CMD_TEXT: u8 = 3;
pub const CMD_IMAGE: u8 = 4;
pub const CMD_TEXT_SCALED: u8 = 5;
pub const CMD_TEXT_MONO: u8 = 6;

/// Window flags bits in `UI_OP_LIST_WINDOWS` binary entries.
pub const WIN_FLAG_ACTIVE: u8 = 1 << 0;
pub const WIN_FLAG_VISIBLE: u8 = 1 << 1;

/// Wire safety bounds guarding against malformed VMO payloads and OOM bombs.
pub const MAX_TITLE_BYTES: usize = 255;
pub const MAX_NODES: usize = 512;
pub const MAX_CMDS: usize = 2048;
pub const MAX_NODE_ACTIONS: usize = 16;
pub const MAX_NODE_CHILDREN: usize = 256;
pub const MAX_STR_BYTES: usize = 4096;
pub const MAX_IMAGE_BYTES: usize = 65_536;

/// Control-frame decoding errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    Size,
    Invalid,
}

/// Packs two signed 32-bit coordinates `(a, b)` into one `u64` control word.
pub const fn pack_i32_pair(a: i32, b: i32) -> u64 {
    ((a as u32) as u64) | (((b as u32) as u64) << 32)
}

/// Unpacks two signed 32-bit coordinates `(a, b)` from one `u64` control word.
pub const fn unpack_i32_pair(word: u64) -> (i32, i32) {
    (
        (word & 0xFFFF_FFFF) as u32 as i32,
        (word >> 32) as u32 as i32,
    )
}

/// Packs two unsigned 32-bit extents `(a, b)` into one `u64` control word.
pub const fn pack_u32_pair(a: u32, b: u32) -> u64 {
    (a as u64) | ((b as u64) << 32)
}

/// Unpacks two unsigned 32-bit extents `(a, b)` from one `u64` control word.
pub const fn unpack_u32_pair(word: u64) -> (u32, u32) {
    ((word & 0xFFFF_FFFF) as u32, (word >> 32) as u32)
}

/// Validates `[offset .. offset + len]` inside a shared VMO buffer of size `vmo_len`.
pub fn validate_vmo_range(offset: u64, len: u64, vmo_len: usize) -> Result<(usize, usize), u64> {
    let start = usize::try_from(offset).map_err(|_| UI_STATUS_BOUNDS)?;
    let count = usize::try_from(len).map_err(|_| UI_STATUS_BOUNDS)?;
    let end = start.checked_add(count).ok_or(UI_STATUS_BOUNDS)?;
    if end > vmo_len {
        return Err(UI_STATUS_BOUNDS);
    }
    Ok((start, count))
}

/// Decoded 64-byte IPC request to `compositor`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    AttachVmo {
        handle: u64,
        bytes: u64,
    },
    Info,
    OpenWindow {
        owner_pid: u64,
        title_offset: u64,
        title_len: u64,
        bounds: Rect,
        flags: u8,
    },
    ActivateWindow {
        window_id: WindowId,
    },
    CloseWindow {
        window_id: WindowId,
        caller_pid: u64,
        is_admin: bool,
    },
    ListWindows {
        out_offset: u64,
        out_cap: u64,
    },
    SetScene {
        window_id: WindowId,
        caller_pid: u64,
        is_admin: bool,
        in_offset: u64,
        in_len: u64,
    },
    GetTree {
        window_id: WindowId,
        out_offset: u64,
        out_cap: u64,
    },
    DispatchAction {
        window_id: WindowId,
        node_id: u32,
        in_offset: u64,
        in_len: u64,
        admin_synthetic: bool,
    },
    PollEvent {
        window_id: WindowId,
        caller_pid: u64,
        is_admin: bool,
        out_offset: u64,
        out_cap: u64,
    },
    Capture {
        window_id: WindowId,
        auth_rect: Rect,
        req_rect: Rect,
    },
    Cursor,
    ResizeWindow {
        window_id: WindowId,
        w: u32,
        h: u32,
    },
    PollLaunch {
        out_offset: u64,
        out_cap: u64,
    },
    ClipboardSet {
        in_offset: u64,
        in_len: u64,
    },
    ClipboardGet {
        out_offset: u64,
        out_cap: u64,
    },
    PresentSurface {
        window_id: WindowId,
        caller_pid: u64,
        is_admin: bool,
        in_offset: u64,
        in_len: u64,
        width: u32,
        height: u32,
        stride_pixels: u32,
        scale: u32,
    },
    SetKeymap {
        mode: u64,
    },
    SetTheme {
        mode: u64,
    },
    Notify {
        in_offset: u64,
        in_len: u64,
    },
    SetStatus {
        in_offset: u64,
        in_len: u64,
        volume_tagged: u64,
        packed_ymd: u64,
        packed_power: u64,
    },
    Screenshot {
        out_offset: u64,
        out_cap: u64,
    },
    SetDisplayMode {
        width: u32,
        height: u32,
    },
    PresentSurfaceRect(PresentRectArgs),
    Ext(ExtRequest),
    Exit,
}

impl Request {
    pub fn encode(self) -> [u8; 64] {
        let words = match self {
            Self::AttachVmo { handle, bytes } => [UI_OP_ATTACH_VMO, handle, bytes, 0, 0, 0, 0, 0],
            Self::Info => [UI_OP_INFO, 0, 0, 0, 0, 0, 0, 0],
            Self::OpenWindow {
                owner_pid,
                title_offset,
                title_len,
                bounds,
                flags,
            } => [
                UI_OP_OPEN_WINDOW,
                owner_pid,
                title_offset,
                title_len,
                pack_i32_pair(bounds.x, bounds.y),
                pack_u32_pair(bounds.w, bounds.h),
                u64::from(flags),
                0,
            ],
            Self::ActivateWindow { window_id } => [
                UI_OP_ACTIVATE_WINDOW,
                u64::from(window_id),
                0,
                0,
                0,
                0,
                0,
                0,
            ],
            Self::CloseWindow {
                window_id,
                caller_pid,
                is_admin,
            } => [
                UI_OP_CLOSE_WINDOW,
                u64::from(window_id),
                caller_pid,
                u64::from(is_admin),
                0,
                0,
                0,
                0,
            ],
            Self::ListWindows {
                out_offset,
                out_cap,
            } => [UI_OP_LIST_WINDOWS, out_offset, out_cap, 0, 0, 0, 0, 0],
            Self::SetScene {
                window_id,
                caller_pid,
                is_admin,
                in_offset,
                in_len,
            } => [
                UI_OP_SET_SCENE,
                u64::from(window_id),
                caller_pid,
                u64::from(is_admin),
                in_offset,
                in_len,
                0,
                0,
            ],
            Self::GetTree {
                window_id,
                out_offset,
                out_cap,
            } => [
                UI_OP_GET_TREE,
                u64::from(window_id),
                out_offset,
                out_cap,
                0,
                0,
                0,
                0,
            ],
            Self::DispatchAction {
                window_id,
                node_id,
                in_offset,
                in_len,
                admin_synthetic,
            } => [
                UI_OP_DISPATCH_ACTION,
                u64::from(window_id),
                u64::from(node_id),
                in_offset,
                in_len,
                u64::from(admin_synthetic),
                0,
                0,
            ],
            Self::PollEvent {
                window_id,
                caller_pid,
                is_admin,
                out_offset,
                out_cap,
            } => [
                UI_OP_POLL_EVENT,
                u64::from(window_id),
                caller_pid,
                u64::from(is_admin),
                out_offset,
                out_cap,
                0,
                0,
            ],
            Self::Capture {
                window_id,
                auth_rect,
                req_rect,
            } => [
                UI_OP_CAPTURE,
                u64::from(window_id),
                pack_i32_pair(auth_rect.x, auth_rect.y),
                pack_u32_pair(auth_rect.w, auth_rect.h),
                pack_i32_pair(req_rect.x, req_rect.y),
                pack_u32_pair(req_rect.w, req_rect.h),
                0,
                0,
            ],
            Self::Cursor => [UI_OP_CURSOR, 0, 0, 0, 0, 0, 0, 0],
            Self::ResizeWindow { window_id, w, h } => [
                UI_OP_RESIZE_WINDOW,
                u64::from(window_id),
                pack_u32_pair(w, h),
                0,
                0,
                0,
                0,
                0,
            ],
            Self::PollLaunch {
                out_offset,
                out_cap,
            } => [UI_OP_POLL_LAUNCH, out_offset, out_cap, 0, 0, 0, 0, 0],
            Self::ClipboardSet { in_offset, in_len } => {
                [UI_OP_CLIPBOARD_SET, in_offset, in_len, 0, 0, 0, 0, 0]
            }
            Self::ClipboardGet {
                out_offset,
                out_cap,
            } => [UI_OP_CLIPBOARD_GET, out_offset, out_cap, 0, 0, 0, 0, 0],
            Self::PresentSurface {
                window_id,
                caller_pid,
                is_admin,
                in_offset,
                in_len,
                width,
                height,
                stride_pixels,
                scale,
            } => [
                UI_OP_PRESENT_SURFACE,
                u64::from(window_id),
                caller_pid,
                u64::from(is_admin),
                in_offset,
                in_len,
                pack_u32_pair(width, height),
                pack_u32_pair(stride_pixels, if scale <= 1 { 0 } else { scale }),
            ],
            Self::SetKeymap { mode } => [UI_OP_SET_KEYMAP, mode, 0, 0, 0, 0, 0, 0],
            Self::SetTheme { mode } => [UI_OP_SET_THEME, mode, 0, 0, 0, 0, 0, 0],
            Self::Notify { in_offset, in_len } => [UI_OP_NOTIFY, in_offset, in_len, 0, 0, 0, 0, 0],
            Self::SetStatus {
                in_offset,
                in_len,
                volume_tagged,
                packed_ymd,
                packed_power,
            } => [
                UI_OP_SET_STATUS,
                in_offset,
                in_len,
                volume_tagged,
                packed_ymd,
                packed_power,
                0,
                0,
            ],
            Self::Screenshot {
                out_offset,
                out_cap,
            } => [UI_OP_SCREENSHOT, out_offset, out_cap, 0, 0, 0, 0, 0],
            Self::SetDisplayMode { width, height } => [
                UI_OP_SET_DISPLAY_MODE,
                u64::from(width),
                u64::from(height),
                0,
                0,
                0,
                0,
                0,
            ],
            Self::PresentSurfaceRect(args) => encode_present_rect_words(args),
            Self::Ext(ext) => ext.encode_words(),
            Self::Exit => [UI_OP_EXIT, 0, 0, 0, 0, 0, 0, 0],
        };
        runtime::encode(words)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let words = runtime::decode(bytes).map_err(|_| WireError::Size)?;
        let (req, trailing_start) = match words[0] {
            UI_OP_ATTACH_VMO if words[1] != 0 => (
                Self::AttachVmo {
                    handle: words[1],
                    bytes: words[2],
                },
                3,
            ),
            UI_OP_INFO => (Self::Info, 1),
            UI_OP_OPEN_WINDOW => {
                let (x, y) = unpack_i32_pair(words[4]);
                let (w, h) = unpack_u32_pair(words[5]);
                let flags = u8::try_from(words[6]).map_err(|_| WireError::Invalid)?;
                (
                    Self::OpenWindow {
                        owner_pid: words[1],
                        title_offset: words[2],
                        title_len: words[3],
                        bounds: Rect::new(x, y, w, h),
                        flags,
                    },
                    7,
                )
            }
            UI_OP_ACTIVATE_WINDOW => {
                let window_id = decode_window_id(words[1])?;
                (Self::ActivateWindow { window_id }, 2)
            }
            UI_OP_CLOSE_WINDOW => {
                let window_id = decode_window_id(words[1])?;
                let is_admin = decode_bool_word(words[3])?;
                (
                    Self::CloseWindow {
                        window_id,
                        caller_pid: words[2],
                        is_admin,
                    },
                    4,
                )
            }
            UI_OP_LIST_WINDOWS if words[2] != 0 => (
                Self::ListWindows {
                    out_offset: words[1],
                    out_cap: words[2],
                },
                3,
            ),
            UI_OP_SET_SCENE if words[5] != 0 => {
                let window_id = decode_window_id(words[1])?;
                let is_admin = decode_bool_word(words[3])?;
                (
                    Self::SetScene {
                        window_id,
                        caller_pid: words[2],
                        is_admin,
                        in_offset: words[4],
                        in_len: words[5],
                    },
                    6,
                )
            }
            UI_OP_GET_TREE if words[3] != 0 => {
                let window_id = decode_window_id(words[1])?;
                (
                    Self::GetTree {
                        window_id,
                        out_offset: words[2],
                        out_cap: words[3],
                    },
                    4,
                )
            }
            UI_OP_DISPATCH_ACTION if words[4] != 0 => {
                let window_id = decode_window_id(words[1])?;
                let node_id = u32::try_from(words[2]).map_err(|_| WireError::Invalid)?;
                let admin_synthetic = decode_bool_word(words[5])?;
                (
                    Self::DispatchAction {
                        window_id,
                        node_id,
                        in_offset: words[3],
                        in_len: words[4],
                        admin_synthetic,
                    },
                    6,
                )
            }
            UI_OP_POLL_EVENT if words[5] != 0 => {
                let window_id = decode_window_id(words[1])?;
                let is_admin = decode_bool_word(words[3])?;
                (
                    Self::PollEvent {
                        window_id,
                        caller_pid: words[2],
                        is_admin,
                        out_offset: words[4],
                        out_cap: words[5],
                    },
                    6,
                )
            }
            UI_OP_CAPTURE => {
                let window_id = decode_window_id(words[1])?;
                let (ax, ay) = unpack_i32_pair(words[2]);
                let (aw, ah) = unpack_u32_pair(words[3]);
                let (rx, ry) = unpack_i32_pair(words[4]);
                let (rw, rh) = unpack_u32_pair(words[5]);
                (
                    Self::Capture {
                        window_id,
                        auth_rect: Rect::new(ax, ay, aw, ah),
                        req_rect: Rect::new(rx, ry, rw, rh),
                    },
                    6,
                )
            }
            UI_OP_CURSOR => (Self::Cursor, 1),
            UI_OP_RESIZE_WINDOW => {
                let window_id = decode_window_id(words[1])?;
                let (w, h) = unpack_u32_pair(words[2]);
                (Self::ResizeWindow { window_id, w, h }, 3)
            }
            UI_OP_POLL_LAUNCH if words[2] != 0 => (
                Self::PollLaunch {
                    out_offset: words[1],
                    out_cap: words[2],
                },
                3,
            ),
            UI_OP_CLIPBOARD_SET => (
                Self::ClipboardSet {
                    in_offset: words[1],
                    in_len: words[2],
                },
                3,
            ),
            UI_OP_CLIPBOARD_GET if words[2] != 0 => (
                Self::ClipboardGet {
                    out_offset: words[1],
                    out_cap: words[2],
                },
                3,
            ),
            UI_OP_PRESENT_SURFACE if words[5] != 0 => {
                let window_id = decode_window_id(words[1])?;
                let is_admin = decode_bool_word(words[3])?;
                let (width, height) = unpack_u32_pair(words[6]);
                let (stride_pixels, raw_scale) = unpack_u32_pair(words[7]);
                if raw_scale > 4 {
                    return Err(WireError::Invalid);
                }
                (
                    Self::PresentSurface {
                        window_id,
                        caller_pid: words[2],
                        is_admin,
                        in_offset: words[4],
                        in_len: words[5],
                        width,
                        height,
                        stride_pixels,
                        scale: raw_scale,
                    },
                    8,
                )
            }
            UI_OP_SET_KEYMAP if words[1] <= 2 => (Self::SetKeymap { mode: words[1] }, 2),
            UI_OP_SET_THEME if words[1] <= 2 => (Self::SetTheme { mode: words[1] }, 2),
            UI_OP_NOTIFY => (
                Self::Notify {
                    in_offset: words[1],
                    in_len: words[2],
                },
                3,
            ),
            UI_OP_SET_STATUS => (
                Self::SetStatus {
                    in_offset: words[1],
                    in_len: words[2],
                    volume_tagged: words[3],
                    packed_ymd: words[4],
                    packed_power: words[5],
                },
                6,
            ),
            UI_OP_SCREENSHOT if words[2] != 0 => (
                Self::Screenshot {
                    out_offset: words[1],
                    out_cap: words[2],
                },
                3,
            ),
            UI_OP_SET_DISPLAY_MODE => (
                Self::SetDisplayMode {
                    width: u32::try_from(words[1]).map_err(|_| WireError::Invalid)?,
                    height: u32::try_from(words[2]).map_err(|_| WireError::Invalid)?,
                },
                3,
            ),
            UI_OP_PRESENT_SURFACE_RECT => (
                Self::PresentSurfaceRect(decode_present_rect_words(words)?),
                8,
            ),
            UI_OP_EXIT => (Self::Exit, 1),
            _ => {
                let (ext, ts) = ExtRequest::decode_words(words)?;
                (Self::Ext(ext), ts)
            }
        };
        if words[trailing_start..].iter().any(|&w| w != 0) {
            return Err(WireError::Invalid);
        }
        Ok(req)
    }
}

/// Decoded 64-byte IPC reply from `compositor`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    pub status: u64,
    pub w1: u64,
    pub w2: u64,
    pub w3: u64,
    pub w4: u64,
    pub w5: u64,
    pub w6: u64,
}

impl Reply {
    pub const fn ok() -> Self {
        Self {
            status: UI_STATUS_OK,
            w1: 0,
            w2: 0,
            w3: 0,
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    pub const fn error(status: u64) -> Self {
        Self {
            status,
            w1: 0,
            w2: 0,
            w3: 0,
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    pub const fn attached(mapped_bytes: u64) -> Self {
        Self {
            status: UI_STATUS_OK,
            w1: mapped_bytes,
            w2: 0,
            w3: 0,
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    pub const fn info(
        width: u32,
        height: u32,
        bpp: u8,
        gop: bool,
        windows: u64,
        blits: u64,
    ) -> Self {
        Self::info_with_flags(width, height, bpp, gop, false, windows, blits)
    }

    pub const fn info_with_flags(
        width: u32,
        height: u32,
        bpp: u8,
        gop: bool,
        gpu_accel: bool,
        windows: u64,
        blits: u64,
    ) -> Self {
        Self::info_with_typography(
            width, height, bpp, gop, gpu_accel, false, 0, 0, 0, windows, blits,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub const fn info_with_typography(
        width: u32,
        height: u32,
        bpp: u8,
        gop: bool,
        gpu_accel: bool,
        ttf_enabled: bool,
        atlas_entries: u64,
        atlas_misses: u64,
        atlas_hits: u64,
        windows: u64,
        blits: u64,
    ) -> Self {
        Self::info_with_gpu_caps(
            width,
            height,
            bpp,
            gop,
            gpu_accel,
            false,
            60,
            ttf_enabled,
            atlas_entries,
            atlas_misses,
            atlas_hits,
            windows,
            blits,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub const fn info_with_gpu_caps(
        width: u32,
        height: u32,
        bpp: u8,
        gop: bool,
        gpu_accel: bool,
        virgl: bool,
        vsync_hz: u32,
        ttf_enabled: bool,
        atlas_entries: u64,
        atlas_misses: u64,
        atlas_hits: u64,
        windows: u64,
        blits: u64,
    ) -> Self {
        Self::info_with_hidpi(
            width,
            height,
            bpp,
            1,
            width,
            height,
            gop,
            gpu_accel,
            virgl,
            vsync_hz,
            ttf_enabled,
            atlas_entries,
            atlas_misses,
            atlas_hits,
            windows,
            blits,
        )
    }

    /// Builds a `UI_OP_INFO` reply carrying logical `(width, height)` in `w1/w2` and optional
    /// native HiDPI metadata `(display_scale, physical_width, physical_height)` packed into
    /// upper bits of `w3` (remaining `w3 == bpp as u64` when `display_scale <= 1`).
    #[allow(clippy::too_many_arguments)]
    pub const fn info_with_hidpi(
        width: u32,
        height: u32,
        bpp: u8,
        display_scale: u8,
        physical_width: u32,
        physical_height: u32,
        gop: bool,
        gpu_accel: bool,
        virgl: bool,
        vsync_hz: u32,
        ttf_enabled: bool,
        atlas_entries: u64,
        atlas_misses: u64,
        atlas_hits: u64,
        windows: u64,
        blits: u64,
    ) -> Self {
        let mut flags = 0u64;
        if gop {
            flags |= 1 << 0;
        }
        if gpu_accel {
            flags |= 1 << 1;
        }
        if ttf_enabled {
            flags |= 1 << 2;
        }
        if virgl {
            flags |= 1 << 3;
        }
        let hz_step = ((vsync_hz / 15) & 0x0F) as u64;
        flags |= hz_step << 4;
        let ent = if atlas_entries > 0xFFF {
            0xFFF
        } else {
            atlas_entries
        };
        let mis = if atlas_misses > 0xF_FFFF {
            0xF_FFFF
        } else {
            atlas_misses
        };
        let hit = if atlas_hits > 0xFF_FFFF {
            0xFF_FFFF
        } else {
            atlas_hits
        };
        flags |= (ent << 8) | (mis << 20) | (hit << 40);
        let w3 = pack_bpp_hidpi(
            bpp,
            display_scale,
            physical_width,
            physical_height,
            width,
            height,
        );
        Self {
            status: UI_STATUS_OK,
            w1: width as u64,
            w2: height as u64,
            w3,
            w4: flags,
            w5: windows,
            w6: blits,
        }
    }

    pub const fn display_mode_ok(width: u32, height: u32, blits: u64) -> Self {
        Self {
            status: UI_STATUS_OK,
            w1: width as u64,
            w2: height as u64,
            w3: blits,
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    pub const fn window_opened(window_id: WindowId) -> Self {
        Self {
            status: UI_STATUS_OK,
            w1: window_id as u64,
            w2: 0,
            w3: 0,
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    pub const fn screenshot_ok(width: u32, height: u32, png_len: u64) -> Self {
        Self {
            status: UI_STATUS_OK,
            w1: width as u64,
            w2: height as u64,
            w3: png_len,
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    pub const fn list_ok(bytes_written: u64, count: u64) -> Self {
        Self {
            status: UI_STATUS_OK,
            w1: bytes_written,
            w2: count,
            w3: 0,
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    pub const fn scene_ok(replaced_chars: u64, blits: u64) -> Self {
        Self {
            status: UI_STATUS_OK,
            w1: replaced_chars,
            w2: blits,
            w3: 0,
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    pub const fn action_ok(queued: u64) -> Self {
        Self {
            status: UI_STATUS_OK,
            w1: queued,
            w2: 0,
            w3: 0,
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    pub const fn poll_empty() -> Self {
        Self::ok()
    }

    pub const fn poll_event(node_id: u32, payload_bytes: u64) -> Self {
        Self::poll_event_with_origin(node_id, payload_bytes, 0)
    }

    pub const fn poll_event_with_origin(
        node_id: u32,
        payload_bytes: u64,
        origin_flags: u64,
    ) -> Self {
        Self {
            status: UI_STATUS_OK,
            w1: 1,
            w2: node_id as u64,
            w3: payload_bytes,
            w4: origin_flags,
            w5: 0,
            w6: 0,
        }
    }

    pub const fn capture_ok(
        fnv1a_hash: u64,
        non_bg_pixels: u64,
        distinct_colors: u64,
        req_w: u64,
        req_h: u64,
    ) -> Self {
        Self {
            status: UI_STATUS_OK,
            w1: fnv1a_hash,
            w2: non_bg_pixels,
            w3: distinct_colors,
            w4: req_w,
            w5: req_h,
            w6: 0,
        }
    }

    pub const fn cursor(
        x: i32,
        y: i32,
        left_down: bool,
        visible: bool,
        input_devices: u64,
        events_received: u64,
    ) -> Self {
        let mut flags = 0u64;
        if left_down {
            flags |= 1 << 0;
        }
        if visible {
            flags |= 1 << 1;
        }
        Self {
            status: UI_STATUS_OK,
            w1: if x > 0 { x as u64 } else { 0 },
            w2: if y > 0 { y as u64 } else { 0 },
            w3: flags,
            w4: input_devices,
            w5: events_received,
            w6: 0,
        }
    }

    pub const fn resized(width: u32, height: u32) -> Self {
        Self {
            status: UI_STATUS_OK,
            w1: width as u64,
            w2: height as u64,
            w3: 0,
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    pub const fn poll_launch_empty() -> Self {
        Self::ok()
    }

    pub const fn poll_launch(bytes_written: u64) -> Self {
        Self {
            status: UI_STATUS_OK,
            w1: bytes_written,
            w2: 1,
            w3: 0,
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    pub fn encode(self) -> [u8; 64] {
        runtime::encode([
            self.status,
            self.w1,
            self.w2,
            self.w3,
            self.w4,
            self.w5,
            self.w6,
            0,
        ])
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let words = runtime::decode(bytes).map_err(|_| WireError::Size)?;
        if words[7] != 0 {
            return Err(WireError::Invalid);
        }
        Ok(Self {
            status: words[0],
            w1: words[1],
            w2: words[2],
            w3: words[3],
            w4: words[4],
            w5: words[5],
            w6: words[6],
        })
    }
}

fn decode_window_id(word: u64) -> Result<WindowId, WireError> {
    let id = u32::try_from(word).map_err(|_| WireError::Invalid)?;
    if id == 0 {
        return Err(WireError::Invalid);
    }
    Ok(id)
}

fn decode_bool_word(word: u64) -> Result<bool, WireError> {
    match word {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(WireError::Invalid),
    }
}

/// Encodes a slice of [`WindowSummary`] records for `UI_OP_LIST_WINDOWS`.
pub fn encode_windows(windows: &[WindowSummary]) -> Result<Vec<u8>, u64> {
    let count = u32::try_from(windows.len()).map_err(|_| UI_STATUS_BOUNDS)?;
    let mut out = Vec::new();
    out.extend_from_slice(&count.to_le_bytes());
    for win in windows {
        out.extend_from_slice(&win.id.to_le_bytes());
        out.extend_from_slice(&win.owner_pid.to_le_bytes());
        out.extend_from_slice(&win.bounds.x.to_le_bytes());
        out.extend_from_slice(&win.bounds.y.to_le_bytes());
        out.extend_from_slice(&win.bounds.w.to_le_bytes());
        out.extend_from_slice(&win.bounds.h.to_le_bytes());
        let mut flags = 0u8;
        if win.active {
            flags |= WIN_FLAG_ACTIVE;
        }
        if win.visible {
            flags |= WIN_FLAG_VISIBLE;
        }
        out.push(flags);
        write_str(&mut out, &win.title, MAX_TITLE_BYTES)?;
    }
    Ok(out)
}

/// Encodes a [`SemanticTree`]'s ordered nodes for `UI_OP_GET_TREE`.
pub fn encode_tree(tree: &SemanticTree) -> Result<(Vec<u8>, usize), u64> {
    let ordered = tree.ordered_ids();
    let mut nodes = Vec::with_capacity(ordered.len());
    for id in ordered {
        if let Some(node) = tree.get(id) {
            nodes.push(node);
        }
    }
    let count = u32::try_from(nodes.len()).map_err(|_| UI_STATUS_BOUNDS)?;
    let mut out = Vec::new();
    out.extend_from_slice(&count.to_le_bytes());
    for node in &nodes {
        write_node(&mut out, node)?;
    }
    Ok((out, nodes.len()))
}

/// Encodes `(nodes, cmds)` for `UI_OP_SET_SCENE`.
pub fn encode_scene(nodes: &[SemanticNode], cmds: &[SceneCmd]) -> Result<Vec<u8>, u64> {
    if nodes.len() > MAX_NODES || cmds.len() > MAX_CMDS {
        return Err(UI_STATUS_BOUNDS);
    }
    let mut out = Vec::new();
    out.extend_from_slice(&(nodes.len() as u32).to_le_bytes());
    for node in nodes {
        write_node(&mut out, node)?;
    }
    out.extend_from_slice(&(cmds.len() as u32).to_le_bytes());
    for cmd in cmds {
        match cmd {
            SceneCmd::FillRect { x, y, w, h, color } => {
                out.push(CMD_FILL_RECT);
                out.extend_from_slice(&x.to_le_bytes());
                out.extend_from_slice(&y.to_le_bytes());
                out.extend_from_slice(&w.to_le_bytes());
                out.extend_from_slice(&h.to_le_bytes());
                out.extend_from_slice(&color.to_le_bytes());
            }
            SceneCmd::Border { x, y, w, h, color } => {
                out.push(CMD_BORDER);
                out.extend_from_slice(&x.to_le_bytes());
                out.extend_from_slice(&y.to_le_bytes());
                out.extend_from_slice(&w.to_le_bytes());
                out.extend_from_slice(&h.to_le_bytes());
                out.extend_from_slice(&color.to_le_bytes());
            }
            SceneCmd::Text { x, y, color, text } => {
                out.push(CMD_TEXT);
                out.extend_from_slice(&x.to_le_bytes());
                out.extend_from_slice(&y.to_le_bytes());
                out.extend_from_slice(&color.to_le_bytes());
                write_str(&mut out, text, MAX_STR_BYTES)?;
            }
            SceneCmd::TextScaled {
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
            SceneCmd::TextMono { x, y, color, text } => {
                out.push(CMD_TEXT_MONO);
                out.extend_from_slice(&x.to_le_bytes());
                out.extend_from_slice(&y.to_le_bytes());
                out.extend_from_slice(&color.to_le_bytes());
                write_str(&mut out, text, MAX_STR_BYTES)?;
            }
            SceneCmd::Image { x, y, w, h, argb } => {
                let expected = (*w as usize)
                    .checked_mul(*h as usize)
                    .ok_or(UI_STATUS_INVALID)?;
                if argb.len() != expected {
                    return Err(UI_STATUS_INVALID);
                }
                let byte_len = argb.len().checked_mul(4).ok_or(UI_STATUS_BOUNDS)?;
                if byte_len > MAX_IMAGE_BYTES {
                    return Err(UI_STATUS_BOUNDS);
                }
                out.push(CMD_IMAGE);
                out.extend_from_slice(&x.to_le_bytes());
                out.extend_from_slice(&y.to_le_bytes());
                out.extend_from_slice(&w.to_le_bytes());
                out.extend_from_slice(&h.to_le_bytes());
                out.extend_from_slice(&(byte_len as u32).to_le_bytes());
                for &px in argb {
                    out.extend_from_slice(&px.to_le_bytes());
                }
            }
            other => encode_v5_cmd(&mut out, other)?,
        }
    }
    Ok(out)
}

/// Decodes a `UI_OP_SET_SCENE` binary VMO payload into `(nodes, cmds)`.
pub fn decode_scene(bytes: &[u8]) -> Result<(Vec<SemanticNode>, Vec<SceneCmd>), u64> {
    let mut r = Reader::new(bytes);
    let node_count = r.read_u32()? as usize;
    if node_count > MAX_NODES {
        return Err(UI_STATUS_BOUNDS);
    }
    let mut nodes = Vec::with_capacity(node_count.min(64));
    for _ in 0..node_count {
        nodes.push(read_node(&mut r)?);
    }

    let cmd_count = r.read_u32()? as usize;
    if cmd_count > MAX_CMDS {
        return Err(UI_STATUS_BOUNDS);
    }
    let mut cmds = Vec::with_capacity(cmd_count.min(64));
    for _ in 0..cmd_count {
        let kind = r.read_u8()?;
        let cmd = match kind {
            CMD_FILL_RECT => SceneCmd::FillRect {
                x: r.read_i32()?,
                y: r.read_i32()?,
                w: r.read_u32()?,
                h: r.read_u32()?,
                color: r.read_u32()?,
            },
            CMD_BORDER => SceneCmd::Border {
                x: r.read_i32()?,
                y: r.read_i32()?,
                w: r.read_u32()?,
                h: r.read_u32()?,
                color: r.read_u32()?,
            },
            CMD_TEXT => SceneCmd::Text {
                x: r.read_i32()?,
                y: r.read_i32()?,
                color: r.read_u32()?,
                text: r.read_str(MAX_STR_BYTES)?,
            },
            CMD_TEXT_SCALED => SceneCmd::TextScaled {
                x: r.read_i32()?,
                y: r.read_i32()?,
                color: r.read_u32()?,
                scale: r.read_u8()?.clamp(1, 3),
                text: r.read_str(MAX_STR_BYTES)?,
            },
            CMD_TEXT_MONO => SceneCmd::TextMono {
                x: r.read_i32()?,
                y: r.read_i32()?,
                color: r.read_u32()?,
                text: r.read_str(MAX_STR_BYTES)?,
            },
            CMD_IMAGE => {
                let x = r.read_i32()?;
                let y = r.read_i32()?;
                let w = r.read_u32()?;
                let h = r.read_u32()?;
                let byte_len = r.read_u32()? as usize;
                let expected_pixels = (w as usize)
                    .checked_mul(h as usize)
                    .ok_or(UI_STATUS_INVALID)?;
                let expected_bytes = expected_pixels.checked_mul(4).ok_or(UI_STATUS_BOUNDS)?;
                if byte_len != expected_bytes || byte_len > MAX_IMAGE_BYTES {
                    return Err(UI_STATUS_INVALID);
                }
                let raw = r.read_exact(byte_len)?;
                let mut argb = Vec::with_capacity(expected_pixels);
                for chunk in raw.as_chunks::<4>().0 {
                    argb.push(u32::from_le_bytes(*chunk));
                }
                SceneCmd::Image { x, y, w, h, argb }
            }
            other => decode_v5_cmd(other, &mut r)?,
        };
        cmds.push(cmd);
    }

    r.finish()?;
    Ok((nodes, cmds))
}

/// Encodes `(action, arg)` for `UI_OP_DISPATCH_ACTION` or `UI_OP_POLL_EVENT`.
pub fn encode_action_payload(action: &str, arg: &str) -> Result<Vec<u8>, u64> {
    if action.is_empty() {
        return Err(UI_STATUS_INVALID);
    }
    let mut out = Vec::with_capacity(4 + action.len() + arg.len());
    write_str(&mut out, action, 64)?;
    write_str(&mut out, arg, MAX_STR_BYTES)?;
    Ok(out)
}

/// Decodes `(action, arg)` for `UI_OP_DISPATCH_ACTION` or `UI_OP_POLL_EVENT`.
pub fn decode_action_payload(bytes: &[u8]) -> Result<(String, String), u64> {
    let mut r = Reader::new(bytes);
    let action = r.read_str(64)?;
    if action.is_empty() {
        return Err(UI_STATUS_INVALID);
    }
    let arg = r.read_str(MAX_STR_BYTES)?;
    r.finish()?;
    Ok((action, arg))
}

fn write_str(out: &mut Vec<u8>, s: &str, max_len: usize) -> Result<(), u64> {
    if s.len() > max_len {
        return Err(UI_STATUS_BOUNDS);
    }
    let len = u16::try_from(s.len()).map_err(|_| UI_STATUS_BOUNDS)?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn write_node(out: &mut Vec<u8>, node: &SemanticNode) -> Result<(), u64> {
    let extra_disabled = node.disabled && !node.actions.iter().any(|a| a == "disabled");
    let action_len = node.actions.len() + usize::from(extra_disabled);
    if action_len > MAX_NODE_ACTIONS || node.children.len() > MAX_NODE_CHILDREN {
        return Err(UI_STATUS_BOUNDS);
    }
    out.extend_from_slice(&node.id.to_le_bytes());
    write_str(out, node.role.as_str(), 32)?;
    write_str(out, &node.name, MAX_STR_BYTES)?;
    write_str(out, &node.text, MAX_STR_BYTES)?;
    write_str(out, &node.value, MAX_STR_BYTES)?;
    write_str(out, &node.href, MAX_STR_BYTES)?;
    out.push(u8::from(node.focused));
    out.extend_from_slice(&node.bounds.x.to_le_bytes());
    out.extend_from_slice(&node.bounds.y.to_le_bytes());
    out.extend_from_slice(&node.bounds.w.to_le_bytes());
    out.extend_from_slice(&node.bounds.h.to_le_bytes());
    out.extend_from_slice(&(action_len as u16).to_le_bytes());
    for action in &node.actions {
        write_str(out, action, 64)?;
    }
    if extra_disabled {
        write_str(out, "disabled", 64)?;
    }
    out.extend_from_slice(&(node.children.len() as u16).to_le_bytes());
    for &child_id in &node.children {
        out.extend_from_slice(&child_id.to_le_bytes());
    }
    Ok(())
}

fn read_node(r: &mut Reader<'_>) -> Result<SemanticNode, u64> {
    let id = r.read_u32()?;
    let role_str = r.read_str(32)?;
    let role = Role::from_str(&role_str).ok_or(UI_STATUS_INVALID)?;
    let name = r.read_str(MAX_STR_BYTES)?;
    let text = r.read_str(MAX_STR_BYTES)?;
    let value = r.read_str(MAX_STR_BYTES)?;
    let href = r.read_str(MAX_STR_BYTES)?;
    let focused = match r.read_u8()? {
        0 => false,
        1 => true,
        _ => return Err(UI_STATUS_INVALID),
    };
    let x = r.read_i32()?;
    let y = r.read_i32()?;
    let w = r.read_u32()?;
    let h = r.read_u32()?;
    let action_count = usize::from(r.read_u16()?);
    if action_count > MAX_NODE_ACTIONS {
        return Err(UI_STATUS_BOUNDS);
    }
    let mut actions = Vec::with_capacity(action_count);
    for _ in 0..action_count {
        actions.push(r.read_str(64)?);
    }
    let child_count = usize::from(r.read_u16()?);
    if child_count > MAX_NODE_CHILDREN {
        return Err(UI_STATUS_BOUNDS);
    }
    let mut children = Vec::with_capacity(child_count.min(32));
    for _ in 0..child_count {
        children.push(r.read_u32()?);
    }
    let disabled = actions.iter().any(|a| a == "disabled");
    Ok(SemanticNode {
        id,
        role,
        name,
        text,
        value,
        href,
        focused: focused && !disabled,
        disabled,
        bounds: Rect::new(x, y, w, h),
        bg_color: None,
        fg_color: Color::TEXT_PRIMARY,
        actions,
        children,
    })
}

pub(super) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(super) const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub(super) fn read_exact(&mut self, len: usize) -> Result<&'a [u8], u64> {
        let end = self.pos.checked_add(len).ok_or(UI_STATUS_INVALID)?;
        let slice = self.buf.get(self.pos..end).ok_or(UI_STATUS_INVALID)?;
        self.pos = end;
        Ok(slice)
    }

    pub(super) fn read_u8(&mut self) -> Result<u8, u64> {
        Ok(self.read_exact(1)?[0])
    }

    pub(super) fn read_u16(&mut self) -> Result<u16, u64> {
        let s = self.read_exact(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    pub(super) fn read_u32(&mut self) -> Result<u32, u64> {
        let s = self.read_exact(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    pub(super) fn read_i32(&mut self) -> Result<i32, u64> {
        let s = self.read_exact(4)?;
        Ok(i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    pub(super) fn read_str(&mut self, max_len: usize) -> Result<String, u64> {
        let len = usize::from(self.read_u16()?);
        if len > max_len {
            return Err(UI_STATUS_BOUNDS);
        }
        let raw = self.read_exact(len)?;
        let s = core::str::from_utf8(raw).map_err(|_| UI_STATUS_INVALID)?;
        Ok(String::from(s))
    }

    pub(super) fn finish(self) -> Result<(), u64> {
        if self.pos != self.buf.len() {
            return Err(UI_STATUS_INVALID);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
