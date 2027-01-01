// SPDX-License-Identifier: Apache-2.0
//! Abstract `compositor` backend trait and Ring-3 IPC + 128 KiB shared-VMO client for `rbus-broker`.

pub mod ext;
pub mod trusted;
pub mod v5_wire;
pub mod v6_wire;
pub use ext::*;
pub use trusted::*;
pub use v5_wire::*;
pub use v6_wire::*;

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
    pub physical_width: u32,
    pub physical_height: u32,
    pub display_scale: u8,
    pub bpp: u8,
    pub gop: bool,
    pub gpu_accel: bool,
    pub virgl: bool,
    pub vsync_hz: u32,
    pub ttf_enabled: bool,
    pub atlas_entries: u64,
    pub atlas_misses: u64,
    pub atlas_hits: u64,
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
    TextMono {
        x: i32,
        y: i32,
        color: u32,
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
    RoundedRect {
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        radius: u16,
        color: u32,
    },
    RoundedBorder {
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        radius: u16,
        thickness: u8,
        color: u32,
    },
    Gradient {
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        radius: u16,
        dir: u8,
        c0: u32,
        c1: u32,
    },
    Shadow {
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        radius: u16,
        elevation: u8,
    },
    Icon {
        x: i32,
        y: i32,
        size: u16,
        icon_id: u16,
        color: u32,
    },
    TextPx {
        x: i32,
        y: i32,
        px_size: u16,
        weight: u8,
        family: u8,
        color: u32,
        text: String,
    },
    PushClip {
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        radius: u16,
    },
    PopClip,
    Circle {
        cx: i32,
        cy: i32,
        radius: u16,
        color: u32,
    },
    CircleStroke {
        cx: i32,
        cy: i32,
        radius: u16,
        thickness: u8,
        color: u32,
    },
    Line {
        x0: i32,
        y0: i32,
        x1: i32,
        y1: i32,
        thickness: u8,
        color: u32,
    },
    TextV6 {
        x: i32,
        y: i32,
        max_w: u16,
        px_size: u16,
        weight: u8,
        family: u8,
        align: u8,
        flags: u8,
        color: u32,
        text: String,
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
    pub origin: UiInputOrigin,
    pub synthetic_admin: bool,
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
    #[allow(clippy::too_many_arguments)]
    fn open_window_with_flags(
        &mut self,
        owner_pid: u64,
        title: &str,
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        _flags: u8,
    ) -> Result<u32, UiCallError> {
        self.open_window(owner_pid, title, x, y, w, h)
    }
    fn activate_window(&mut self, window_id: u32) -> Result<(), UiCallError>;
    fn close_window(
        &mut self,
        window_id: u32,
        caller_pid: u64,
        is_admin: bool,
    ) -> Result<(), UiCallError>;
    /// Closes every compositor window owned by `owner_pid` (used on client disconnect teardown).
    fn close_windows_for_pid(&mut self, owner_pid: u64) -> usize {
        if owner_pid == 0 {
            return 0;
        }
        let Ok(windows) = self.list_windows() else {
            return 0;
        };
        let mut closed = 0usize;
        for win in windows {
            if win.owner_pid == owner_pid && self.close_window(win.id, owner_pid, true).is_ok() {
                closed += 1;
            }
        }
        closed
    }
    fn set_scene(
        &mut self,
        window_id: u32,
        caller_pid: u64,
        is_admin: bool,
        nodes: &[UiNode],
        cmds: &[UiSceneCmd],
    ) -> Result<UiSceneResult, UiCallError>;
    /// Fast-path `UI_OP_SET_SCENE` forwarding pre-encoded `[cmd_count: u32 LE || cmds...]`
    /// without decoding `Value::Map` commands.
    fn set_scene_raw_cmds(
        &mut self,
        window_id: u32,
        caller_pid: u64,
        is_admin: bool,
        nodes: &[UiNode],
        cmds_bin: &[u8],
    ) -> Result<UiSceneResult, UiCallError> {
        let _ = encode_scene_payload_raw_cmds(nodes, cmds_bin)?;
        self.set_scene(window_id, caller_pid, is_admin, nodes, &[])
    }
    /// Fast-path `UI_OP_SET_SCENE` submitting already-validated `[nodes_encoded || cmds_bin]`
    /// bytes without re-encoding `nodes` + `cmds_bin` a second time.
    fn set_scene_encoded(
        &mut self,
        window_id: u32,
        caller_pid: u64,
        is_admin: bool,
        nodes: &[UiNode],
        cmds_bin: &[u8],
        _encoded: &[u8],
    ) -> Result<UiSceneResult, UiCallError> {
        self.set_scene_raw_cmds(window_id, caller_pid, is_admin, nodes, cmds_bin)
    }
    fn get_tree(&mut self, window_id: u32) -> Result<Vec<UiNode>, UiCallError>;
    fn dispatch_action(
        &mut self,
        window_id: u32,
        node_id: u32,
        action: &str,
        arg: &str,
    ) -> Result<u64, UiCallError>;
    fn dispatch_action_with_admin(
        &mut self,
        window_id: u32,
        node_id: u32,
        action: &str,
        arg: &str,
        _is_admin: bool,
    ) -> Result<u64, UiCallError> {
        self.dispatch_action(window_id, node_id, action, arg)
    }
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
    fn set_status_text_full(
        &mut self,
        text: &str,
        volume: Option<u8>,
        ymd: Option<(u16, u8, u8)>,
        _power: Option<(bool, bool, u8, u16)>,
    ) -> Result<u64, UiCallError> {
        self.set_status_text_with_telemetry(text, volume, ymd)
    }
    fn screenshot(&mut self) -> Result<(u32, u32, Vec<u8>), UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "ui_unavailable"))
    }
    fn set_display_mode(
        &mut self,
        _width: u32,
        _height: u32,
    ) -> Result<(u32, u32, u64), UiCallError> {
        Err(UiCallError::new(
            RBusError::Unsupported,
            "display_mode_unsupported",
        ))
    }
    fn a11y_status(&mut self) -> Result<UiA11yStatus, UiCallError> {
        Ok(UiA11yStatus::default())
    }
    fn a11y_config(
        &mut self,
        _high_contrast: Option<bool>,
        _screen_reader: Option<bool>,
        _magnifier_pct: Option<u16>,
        _focus_ring: Option<bool>,
    ) -> Result<UiA11yStatus, UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "a11y_unsupported"))
    }
    fn a11y_log(&mut self, _limit: u32) -> Result<Vec<UiA11yEntry>, UiCallError> {
        Ok(Vec::new())
    }
    fn focus_cycle(
        &mut self,
        _window_id: u32,
        _reverse: bool,
    ) -> Result<UiFocusResult, UiCallError> {
        Err(UiCallError::new(
            RBusError::Unsupported,
            "focus_unsupported",
        ))
    }
    fn monitors(
        &mut self,
        _secondary: Option<bool>,
        _width: u32,
        _height: u32,
        _scale_pct: u16,
    ) -> Result<Vec<UiMonitorDesc>, UiCallError> {
        Ok(Vec::new())
    }
    fn set_scale(&mut self, _scale_pct: Option<u16>) -> Result<(u16, u64), UiCallError> {
        Ok((100, 0))
    }
    #[allow(clippy::too_many_arguments)]
    fn present_surface_zc(
        &mut self,
        window_id: u32,
        caller_pid: u64,
        is_admin: bool,
        width: u32,
        height: u32,
        stride_pixels: u32,
        scale: u32,
        argb_bytes: &[u8],
    ) -> Result<(u64, u64), UiCallError> {
        let blits = self.present_surface(
            window_id,
            caller_pid,
            is_admin,
            width,
            height,
            stride_pixels,
            scale,
            argb_bytes,
        )?;
        Ok((blits, 0))
    }
    fn get_shell_config(&mut self) -> Result<UiShellConfig, UiCallError> {
        Ok(UiShellConfig::default())
    }
    fn set_shell_config(&mut self, packed: u64) -> Result<UiShellConfig, UiCallError> {
        UiShellConfig::default().apply_patch(packed)
    }
    fn set_shell_telemetry(&mut self, packed: u64) -> Result<(), UiCallError> {
        let _ = UiShellTelemetry::unpack_u64(packed)?;
        Ok(())
    }
    fn set_wifi_ssid(&mut self, _ssid: &str) -> Result<(), UiCallError> {
        Ok(())
    }
    fn shell_control(
        &mut self,
        sub_op: u64,
        arg1: u64,
        arg2: u64,
    ) -> Result<UiShellState, UiCallError> {
        UiShellState::default().apply_control(sub_op, arg1, arg2)
    }
    /// Raw `UI_OP_SHELL_CONTROL` variant returning `(reply[1], reply[2])` directly for
    /// telemetry sub-ops such as `SHELL_CTRL_QUERY_PERF` (`sub_op = 8`).
    fn shell_control_raw(
        &mut self,
        sub_op: u64,
        arg1: u64,
        arg2: u64,
    ) -> Result<(u64, u64), UiCallError> {
        let st = self.shell_control(sub_op, arg1, arg2)?;
        Ok((st.pack(), 0))
    }
    fn trusted_prompt_show(
        &mut self,
        _req: &UiTrustedPromptRequest,
    ) -> Result<UiTrustedPromptShown, UiCallError> {
        Err(UiCallError::new(
            RBusError::Unsupported,
            "trusted_prompt_unsupported",
        ))
    }
    fn trusted_prompt_poll(&mut self) -> Result<UiTrustedPromptPoll, UiCallError> {
        Err(UiCallError::new(
            RBusError::Unsupported,
            "trusted_prompt_unsupported",
        ))
    }
    fn trusted_prompt_dismiss(
        &mut self,
        _prompt_id: u64,
    ) -> Result<UiTrustedPromptDismissed, UiCallError> {
        Err(UiCallError::new(
            RBusError::Unsupported,
            "trusted_prompt_unsupported",
        ))
    }
    #[allow(clippy::too_many_arguments)]
    fn present_surface_rect(
        &mut self,
        _window_id: u32,
        _caller_pid: u64,
        _is_admin: bool,
        _dst_x: u32,
        _dst_y: u32,
        _width: u32,
        _height: u32,
        _reset: bool,
        _commit: bool,
        _argb_bytes: &[u8],
    ) -> Result<u64, UiCallError> {
        Err(UiCallError::new(
            RBusError::Unsupported,
            "present_surface_rect_unsupported",
        ))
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
pub const UI_OP_SET_DISPLAY_MODE: u64 = 24;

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
pub const UI_STATUS_DENIED: u64 = 9;

const CMD_FILL_RECT: u8 = 1;
const CMD_BORDER: u8 = 2;
const CMD_TEXT: u8 = 3;
const CMD_IMAGE: u8 = 4;
const CMD_TEXT_SCALED: u8 = 5;
const CMD_TEXT_MONO: u8 = 6;

const WIN_FLAG_ACTIVE: u8 = 1 << 0;
const WIN_FLAG_VISIBLE: u8 = 1 << 1;

const MAX_TITLE_BYTES: usize = 255;
pub(super) const MAX_NODES: usize = 512;
pub(super) const MAX_CMDS: usize = 2048;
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
        UI_STATUS_DENIED => UiCallError::new(RBusError::Denied, "trusted_prompt_active"),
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

/// Decodes a `UI_OP_INFO` 64-byte IPC reply word array into [`UiInfo`].
///
/// Supports both legacy 1x replies (`reply[3] == bpp`) and v6 native HiDPI replies where
/// `reply[3]` packs `bpp | (display_scale << 8) | (physical_width << 16) | (physical_height << 32)`.
pub fn decode_info_reply(reply: [u64; 8]) -> Result<UiInfo, UiCallError> {
    if reply[0] != UI_STATUS_OK {
        return Err(map_ui_status(reply[0]));
    }
    let width =
        u32::try_from(reply[1]).map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
    let height =
        u32::try_from(reply[2]).map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
    if (reply[3] >> 48) != 0 {
        return Err(UiCallError::new(RBusError::Io, "ipc_protocol"));
    }
    let bpp = (reply[3] & 0xFF) as u8;
    let raw_ds = ((reply[3] >> 8) & 0xFF) as u8;
    let display_scale = match raw_ds {
        0 => 1,
        1 | 2 => raw_ds,
        _ => return Err(UiCallError::new(RBusError::Io, "ipc_protocol")),
    };
    let raw_pw = ((reply[3] >> 16) & 0xFFFF) as u32;
    let raw_ph = ((reply[3] >> 32) & 0xFFFF) as u32;
    let physical_width = if raw_pw == 0 {
        width.saturating_mul(u32::from(display_scale))
    } else {
        raw_pw
    };
    let physical_height = if raw_ph == 0 {
        height.saturating_mul(u32::from(display_scale))
    } else {
        raw_ph
    };
    let hz_step = ((reply[4] >> 4) & 0x0F) as u32;
    Ok(UiInfo {
        width,
        height,
        physical_width,
        physical_height,
        display_scale,
        bpp,
        gop: (reply[4] & 1) != 0,
        gpu_accel: (reply[4] & 2) != 0,
        virgl: (reply[4] & 8) != 0,
        vsync_hz: if hz_step == 0 { 60 } else { hz_step * 15 },
        ttf_enabled: (reply[4] & 4) != 0,
        atlas_entries: (reply[4] >> 8) & 0xFFF,
        atlas_misses: (reply[4] >> 20) & 0xF_FFFF,
        atlas_hits: (reply[4] >> 40) & 0xFF_FFFF,
        windows: reply[5],
        blits: reply[6],
    })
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
            UiSceneCmd::TextMono { x, y, color, text } => {
                out.push(CMD_TEXT_MONO);
                out.extend_from_slice(&x.to_le_bytes());
                out.extend_from_slice(&y.to_le_bytes());
                out.extend_from_slice(&color.to_le_bytes());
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
            other => encode_v5_scene_cmd(&mut out, other)?,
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

pub(super) fn write_node(out: &mut Vec<u8>, node: &UiNode) -> Result<(), UiCallError> {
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

pub(super) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(super) const fn new(buf: &'a [u8]) -> Self {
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

    pub(super) fn read_u8(&mut self) -> Result<u8, UiCallError> {
        Ok(self.read_exact(1)?[0])
    }

    pub(super) fn read_u16(&mut self) -> Result<u16, UiCallError> {
        let s = self.read_exact(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    pub(super) fn read_u32(&mut self) -> Result<u32, UiCallError> {
        let s = self.read_exact(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    pub(super) fn read_i32(&mut self) -> Result<i32, UiCallError> {
        let s = self.read_exact(4)?;
        Ok(i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    pub(super) fn read_u64(&mut self) -> Result<u64, UiCallError> {
        let s = self.read_exact(8)?;
        Ok(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    pub(super) fn read_str(&mut self, max_len: usize) -> Result<String, UiCallError> {
        let len = usize::from(self.read_u16()?);
        if len > max_len {
            return Err(UiCallError::new(RBusError::Io, "ipc_protocol"));
        }
        let raw = self.read_exact(len)?;
        let s = core::str::from_utf8(raw)
            .map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
        Ok(String::from(s))
    }

    pub(super) fn finish(self) -> Result<(), UiCallError> {
        if self.pos != self.buf.len() {
            return Err(UiCallError::new(RBusError::Io, "ipc_protocol"));
        }
        Ok(())
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::CompositorClient;

#[cfg(test)]
mod tests;
