// SPDX-License-Identifier: Apache-2.0
//! Guest Ring-3 IPC + shared-VMO `CompositorClient` implementation.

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
                    if let Ok(stale) = endpoint.receive() {
                        if self.expected_pid != 0 && stale.sender() != self.expected_pid {
                            return Err(UiCallError::new(RBusError::Denied, "ui_sender_mismatch"));
                        }
                        if crate::net_client_async::is_stale_correlation(stale.correlation(), corr)
                        {
                            continue;
                        }
                        return Err(UiCallError::new(RBusError::Io, "ipc_protocol"));
                    }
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
                    if self.expected_pid != 0 && reply.sender() != self.expected_pid {
                        return Err(UiCallError::new(RBusError::Denied, "ui_sender_mismatch"));
                    }
                    if crate::net_client_async::is_stale_correlation(reply.correlation(), corr) {
                        continue;
                    }
                    if reply.correlation() != corr {
                        return Err(UiCallError::new(RBusError::Io, "ipc_protocol"));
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
        decode_info_reply(reply)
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
        self.open_window_with_flags(owner_pid, title, x, y, w, h, 0)
    }

    fn open_window_with_flags(
        &mut self,
        owner_pid: u64,
        title: &str,
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        flags: u8,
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
                u64::from(flags),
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

    fn set_scene_raw_cmds(
        &mut self,
        window_id: u32,
        caller_pid: u64,
        is_admin: bool,
        nodes: &[UiNode],
        cmds_bin: &[u8],
    ) -> Result<UiSceneResult, UiCallError> {
        let encoded = encode_scene_payload_raw_cmds(nodes, cmds_bin)?;
        self.set_scene_encoded(window_id, caller_pid, is_admin, nodes, cmds_bin, &encoded)
    }

    fn set_scene_encoded(
        &mut self,
        window_id: u32,
        caller_pid: u64,
        is_admin: bool,
        _nodes: &[UiNode],
        _cmds_bin: &[u8],
        encoded: &[u8],
    ) -> Result<UiSceneResult, UiCallError> {
        let (off, len) = self.write_in(encoded)?;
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
        self.dispatch_action_with_admin(window_id, node_id, action, arg, false)
    }

    fn dispatch_action_with_admin(
        &mut self,
        window_id: u32,
        node_id: u32,
        action: &str,
        arg: &str,
        is_admin: bool,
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
                u64::from(is_admin),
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
                origin: UiInputOrigin::Hardware,
                synthetic_admin: false,
            });
        }
        let node_id =
            u32::try_from(reply[2]).map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
        let byte_len = usize::try_from(reply[3])
            .map_err(|_| UiCallError::new(RBusError::TooLarge, "bounds"))?;
        let (origin, synthetic_admin) = decode_event_origin_flags(reply[4])?;
        let raw = self.read_out(byte_len)?;
        let (action, arg) = decode_event_payload(&raw)?;
        Ok(UiEvent {
            has_event: true,
            node_id,
            action,
            arg,
            origin,
            synthetic_admin,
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
        let non_bg_pixels =
            u32::try_from(reply[2]).map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
        let distinct_colors =
            u32::try_from(reply[3]).map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
        let width =
            u32::try_from(reply[4]).map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
        let height =
            u32::try_from(reply[5]).map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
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
        let x =
            i32::try_from(reply[1]).map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
        let y =
            i32::try_from(reply[2]).map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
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

    fn resize_window(&mut self, window_id: u32, w: u32, h: u32) -> Result<(u32, u32), UiCallError> {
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
        let actual_w =
            u32::try_from(reply[1]).map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
        let actual_h =
            u32::try_from(reply[2]).map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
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
        self.present_surface_zc(
            window_id,
            caller_pid,
            is_admin,
            width,
            height,
            stride_pixels,
            scale,
            argb_bytes,
        )
        .map(|(blits, _)| blits)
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
        self.set_status_text_full(text, None, None, None)
    }

    fn set_status_text_with_telemetry(
        &mut self,
        text: &str,
        volume: Option<u8>,
        ymd: Option<(u16, u8, u8)>,
    ) -> Result<u64, UiCallError> {
        self.set_status_text_full(text, volume, ymd, None)
    }

    fn set_status_text_full(
        &mut self,
        text: &str,
        volume: Option<u8>,
        ymd: Option<(u16, u8, u8)>,
        power: Option<(bool, bool, u8, u16)>,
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
        let packed_power = power.map_or(0, |(ac, bat, pct, temp)| {
            let mut word = 0x8000_0000u64;
            if ac {
                word |= 0x4000_0000;
            }
            if bat {
                word |= 0x2000_0000;
            }
            word | (u64::from(pct.min(100)) << 16) | u64::from(temp.min(2000))
        });
        let reply = self.rpc(
            [
                UI_OP_SET_STATUS,
                in_off,
                in_len,
                volume_tagged,
                packed_ymd,
                packed_power,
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

    fn set_display_mode(
        &mut self,
        width: u32,
        height: u32,
    ) -> Result<(u32, u32, u64), UiCallError> {
        let reply = self.rpc(
            [
                UI_OP_SET_DISPLAY_MODE,
                u64::from(width),
                u64::from(height),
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
        let actual_w =
            u32::try_from(reply[1]).map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
        let actual_h =
            u32::try_from(reply[2]).map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
        Ok((actual_w, actual_h, reply[3]))
    }

    fn a11y_status(&mut self) -> Result<UiA11yStatus, UiCallError> {
        let reply = self.rpc([UI_OP_A11Y_STATUS, 0, 0, 0, 0, 0, 0, 0], RPC_TIMEOUT_TICKS)?;
        if reply[0] != UI_STATUS_OK {
            return Err(map_ui_status(reply[0]));
        }
        decode_a11y_status_reply(reply)
    }

    fn a11y_config(
        &mut self,
        high_contrast: Option<bool>,
        screen_reader: Option<bool>,
        magnifier_pct: Option<u16>,
        focus_ring: Option<bool>,
    ) -> Result<UiA11yStatus, UiCallError> {
        let reply = self.rpc(
            [
                UI_OP_A11Y_CONFIG,
                tri_state_mode(high_contrast),
                tri_state_mode(screen_reader),
                u64::from(magnifier_pct.unwrap_or(0)),
                tri_state_mode(focus_ring),
                0,
                0,
                0,
            ],
            RPC_TIMEOUT_TICKS,
        )?;
        if reply[0] != UI_STATUS_OK {
            return Err(map_ui_status(reply[0]));
        }
        decode_a11y_status_reply(reply)
    }

    fn a11y_log(&mut self, limit: u32) -> Result<Vec<UiA11yEntry>, UiCallError> {
        let reply = self.rpc(
            [
                UI_OP_A11Y_LOG,
                OUT_OFF as u64,
                OUT_CAP as u64,
                u64::from(limit),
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
        decode_a11y_log_payload(&raw)
    }

    fn focus_cycle(&mut self, window_id: u32, reverse: bool) -> Result<UiFocusResult, UiCallError> {
        let reply = self.rpc(
            [
                UI_OP_FOCUS_CYCLE,
                u64::from(window_id),
                u64::from(reverse),
                OUT_OFF as u64,
                OUT_CAP as u64,
                0,
                0,
                0,
            ],
            RPC_TIMEOUT_TICKS,
        )?;
        if reply[0] != UI_STATUS_OK {
            return Err(map_ui_status(reply[0]));
        }
        let has_node = reply[1] != 0;
        let node_id =
            u32::try_from(reply[2]).map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
        let byte_len = usize::try_from(reply[3])
            .map_err(|_| UiCallError::new(RBusError::TooLarge, "bounds"))?;
        let announcement = if byte_len == 0 {
            String::new()
        } else {
            let raw = self.read_out(byte_len)?;
            let s = core::str::from_utf8(&raw)
                .map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
            String::from(s)
        };
        Ok(UiFocusResult {
            has_node,
            node_id,
            announcement,
            blits: reply[4],
        })
    }

    fn monitors(
        &mut self,
        secondary: Option<bool>,
        width: u32,
        height: u32,
        scale_pct: u16,
    ) -> Result<Vec<UiMonitorDesc>, UiCallError> {
        let reply = self.rpc(
            [
                UI_OP_MONITORS,
                OUT_OFF as u64,
                OUT_CAP as u64,
                tri_state_mode(secondary),
                pack_u32_pair(width, height),
                u64::from(scale_pct),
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
        decode_monitors_payload(&raw)
    }

    fn set_scale(&mut self, scale_pct: Option<u16>) -> Result<(u16, u64), UiCallError> {
        let reply = self.rpc(
            [
                UI_OP_SET_SCALE,
                u64::from(scale_pct.unwrap_or(0)),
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
        let active =
            u16::try_from(reply[1]).map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
        Ok((active, reply[2]))
    }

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
        let (off, len) = self.write_in(argb_bytes)?;
        let reply = self.rpc(
            [
                UI_OP_PRESENT_SURFACE_ZC,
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
        Ok((reply[2], reply[3]))
    }

    fn get_shell_config(&mut self) -> Result<UiShellConfig, UiCallError> {
        let reply = self.rpc(
            [UI_OP_GET_SHELL_CONFIG, 0, 0, 0, 0, 0, 0, 0],
            RPC_TIMEOUT_TICKS,
        )?;
        if reply[0] != UI_STATUS_OK {
            return Err(map_ui_status(reply[0]));
        }
        UiShellConfig::unpack(reply[1])
    }

    fn set_shell_config(&mut self, packed: u64) -> Result<UiShellConfig, UiCallError> {
        let reply = self.rpc(
            [UI_OP_SET_SHELL_CONFIG, packed, 0, 0, 0, 0, 0, 0],
            RPC_TIMEOUT_TICKS,
        )?;
        if reply[0] != UI_STATUS_OK {
            return Err(map_ui_status(reply[0]));
        }
        UiShellConfig::unpack(reply[1])
    }

    fn set_shell_telemetry(&mut self, packed: u64) -> Result<(), UiCallError> {
        let reply = self.rpc(
            [UI_OP_SET_TELEMETRY, packed, 0, 0, 0, 0, 0, 0],
            RPC_TIMEOUT_TICKS,
        )?;
        if reply[0] != UI_STATUS_OK {
            return Err(map_ui_status(reply[0]));
        }
        Ok(())
    }

    fn set_wifi_ssid(&mut self, ssid: &str) -> Result<(), UiCallError> {
        let bytes = ssid.as_bytes();
        if bytes.len() > MAX_WIFI_SSID_BYTES {
            return Err(UiCallError::new(RBusError::TooLarge, "wifi_ssid_too_long"));
        }
        let (off, len) = if bytes.is_empty() {
            (0, 0)
        } else {
            self.write_in(bytes)?
        };
        let reply = self.rpc(
            [UI_OP_SET_WIFI_SSID, off, len, 0, 0, 0, 0, 0],
            RPC_TIMEOUT_TICKS,
        )?;
        if reply[0] != UI_STATUS_OK {
            return Err(map_ui_status(reply[0]));
        }
        Ok(())
    }

    fn shell_control(
        &mut self,
        sub_op: u64,
        arg1: u64,
        arg2: u64,
    ) -> Result<UiShellState, UiCallError> {
        let (w1, _) = self.shell_control_raw(sub_op, arg1, arg2)?;
        UiShellState::unpack(w1)
    }

    fn shell_control_raw(
        &mut self,
        sub_op: u64,
        arg1: u64,
        arg2: u64,
    ) -> Result<(u64, u64), UiCallError> {
        let reply = self.rpc(
            [UI_OP_SHELL_CONTROL, sub_op, arg1, arg2, 0, 0, 0, 0],
            RPC_TIMEOUT_TICKS,
        )?;
        if reply[0] != UI_STATUS_OK {
            return Err(map_ui_status(reply[0]));
        }
        Ok((reply[1], reply[2]))
    }

    fn trusted_prompt_show(
        &mut self,
        req: &UiTrustedPromptRequest,
    ) -> Result<UiTrustedPromptShown, UiCallError> {
        let encoded = encode_trusted_prompt_payload(req)?;
        let (off, len) = self.write_in(&encoded)?;
        let reply = self.rpc(
            [UI_OP_TRUSTED_PROMPT_SHOW, off, len, 0, 0, 0, 0, 0],
            RPC_TIMEOUT_TICKS,
        )?;
        if reply[0] != UI_STATUS_OK {
            return Err(map_ui_status(reply[0]));
        }
        Ok(UiTrustedPromptShown {
            prompt_id: reply[1],
            created_ms: reply[2],
            blits: reply[3],
        })
    }

    fn trusted_prompt_poll(&mut self) -> Result<UiTrustedPromptPoll, UiCallError> {
        let reply = self.rpc(
            [UI_OP_TRUSTED_PROMPT_POLL, 0, 0, 0, 0, 0, 0, 0],
            RPC_TIMEOUT_TICKS,
        )?;
        if reply[0] != UI_STATUS_OK {
            return Err(map_ui_status(reply[0]));
        }
        decode_trusted_prompt_poll_reply(reply)
    }

    fn trusted_prompt_dismiss(
        &mut self,
        prompt_id: u64,
    ) -> Result<UiTrustedPromptDismissed, UiCallError> {
        let reply = self.rpc(
            [UI_OP_TRUSTED_PROMPT_DISMISS, prompt_id, 0, 0, 0, 0, 0, 0],
            RPC_TIMEOUT_TICKS,
        )?;
        if reply[0] != UI_STATUS_OK {
            return Err(map_ui_status(reply[0]));
        }
        Ok(UiTrustedPromptDismissed {
            dismissed: reply[1] != 0,
            prompt_id: reply[2],
            blits: reply[3],
        })
    }

    fn present_surface_rect(
        &mut self,
        window_id: u32,
        caller_pid: u64,
        is_admin: bool,
        dst_x: u32,
        dst_y: u32,
        width: u32,
        height: u32,
        reset: bool,
        commit: bool,
        argb_bytes: &[u8],
    ) -> Result<u64, UiCallError> {
        let (off, len) = self.write_in(argb_bytes)?;
        let reply = self.rpc(
            [
                UI_OP_PRESENT_SURFACE_RECT,
                u64::from(window_id),
                caller_pid,
                pack_present_rect_flags(is_admin, reset, commit),
                off,
                len,
                pack_u32_pair(dst_x, dst_y),
                pack_u32_pair(width, height),
            ],
            RPC_TIMEOUT_TICKS,
        )?;
        if reply[0] != UI_STATUS_OK {
            return Err(map_ui_status(reply[0]));
        }
        Ok(reply[2])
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
