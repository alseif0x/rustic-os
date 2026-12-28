// SPDX-License-Identifier: Apache-2.0
//! `ui.*` semantic compositor RPC handlers and scene node/draw-command parsers.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{CallRequest, RBusError, Value};

use crate::ui_client::{UiNode, UiSceneCmd};

use super::*;

/// Window placement flags restricted to administrator clients (`WIN_FLAG_OVERLAY`,
/// `WIN_FLAG_ALWAYS_ON_TOP`). Stripped from unprivileged `ui.open` calls to prevent
/// untrusted clickjacking or hidden floating overlays over admin surfaces.
const WIN_FLAG_OVERLAY: u8 = 1 << 2;
const WIN_FLAG_ALWAYS_ON_TOP: u8 = 1 << 4;
const ADMIN_ONLY_WIN_FLAGS: u8 = WIN_FLAG_OVERLAY | WIN_FLAG_ALWAYS_ON_TOP;

impl<F: BrokerFs> BrokerEngine<F> {
    pub(super) fn exec_ui_info(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let info = ui.info().map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![
            (String::from("width"), Value::U64(u64::from(info.width))),
            (String::from("height"), Value::U64(u64::from(info.height))),
            (String::from("bpp"), Value::U64(u64::from(info.bpp))),
            (String::from("gop"), Value::Bool(info.gop)),
            (String::from("gpu_accel"), Value::Bool(info.gpu_accel)),
            (String::from("virgl"), Value::Bool(info.virgl)),
            (
                String::from("vsync_hz"),
                Value::U64(u64::from(info.vsync_hz)),
            ),
            (
                String::from("backend"),
                Value::Str(String::from(if info.gpu_accel {
                    "virtio-gpu"
                } else if info.gop {
                    "gop"
                } else {
                    "headless"
                })),
            ),
            (String::from("windows"), Value::U64(info.windows)),
            (String::from("blits"), Value::U64(info.blits)),
            (String::from("ttf_enabled"), Value::Bool(info.ttf_enabled)),
            (
                String::from("atlas_entries"),
                Value::U64(info.atlas_entries),
            ),
            (String::from("atlas_misses"), Value::U64(info.atlas_misses)),
            (String::from("atlas_hits"), Value::U64(info.atlas_hits)),
        ]);
        Ok((None, payload, String::from("service:ui")))
    }

    pub(super) fn exec_ui_cursor(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let cursor = ui.cursor().map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![
            (String::from("x"), Value::U64(cursor.x.max(0) as u64)),
            (String::from("y"), Value::U64(cursor.y.max(0) as u64)),
            (String::from("left_down"), Value::Bool(cursor.left_down)),
            (String::from("visible"), Value::Bool(cursor.visible)),
            (
                String::from("input_devices"),
                Value::U64(cursor.input_devices),
            ),
            (
                String::from("events_received"),
                Value::U64(cursor.events_received),
            ),
        ]);
        Ok((None, payload, String::from("service:ui")))
    }

    pub(super) fn exec_ui_resize(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let window_id = require_window_id_arg(req)?;
        let w = require_u32_arg(req, "w")?;
        let h = require_u32_arg(req, "h")?;
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let (actual_w, actual_h) = ui
            .resize_window(window_id, w, h)
            .map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![
            (String::from("w"), Value::U64(u64::from(actual_w))),
            (String::from("h"), Value::U64(u64::from(actual_h))),
        ]);
        Ok((None, payload, format!("ui:window:{window_id}")))
    }

    pub(super) fn exec_ui_set_display_mode(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let width = require_u32_arg(req, "width")?;
        let height = require_u32_arg(req, "height")?;
        if !(640..=1920).contains(&width)
            || !(480..=1200).contains(&height)
            || !width.is_multiple_of(8)
            || !height.is_multiple_of(8)
        {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_display_mode",
            ));
        }
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let (actual_w, actual_h, blits) = ui
            .set_display_mode(width, height)
            .map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![
            (String::from("width"), Value::U64(u64::from(actual_w))),
            (String::from("height"), Value::U64(u64::from(actual_h))),
            (String::from("blits"), Value::U64(blits)),
        ]);
        Ok((None, payload, String::from("service:ui")))
    }

    pub(super) fn exec_ui_poll_launch(
        &mut self,
        caller: CallerContext,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let app = ui.poll_launch().map_err(ExecFailure::from_ui)?;
        let (has_launch, app_name) = match app {
            Some(name) => (true, name),
            None => (false, String::new()),
        };
        let payload = Value::Map(vec![
            (String::from("has_launch"), Value::Bool(has_launch)),
            (String::from("app"), Value::Str(app_name)),
        ]);
        Ok((None, payload, String::from("service:ui")))
    }

    pub(super) fn exec_ui_clipboard_set(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let text = match req.arg("text") {
            Some(Value::Str(s)) => s.as_str(),
            _ => {
                return Err(ExecFailure::with_detail(RBusError::Invalid, "missing_text"));
            }
        };
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let bytes = ui.clipboard_set(text).map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![(String::from("bytes"), Value::U64(bytes))]);
        Ok((None, payload, String::from("service:ui")))
    }

    pub(super) fn exec_ui_clipboard_get(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let text = ui.clipboard_get().map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![(String::from("text"), Value::Str(text))]);
        Ok((None, payload, String::from("service:ui")))
    }

    pub(super) fn exec_ui_windows(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let windows = ui.list_windows().map_err(ExecFailure::from_ui)?;
        let items = windows
            .into_iter()
            .map(|w| {
                Value::Map(vec![
                    (String::from("id"), Value::U64(u64::from(w.id))),
                    (String::from("owner_pid"), Value::U64(w.owner_pid)),
                    (String::from("title"), Value::Str(w.title)),
                    (String::from("x"), Value::U64(w.x.max(0) as u64)),
                    (String::from("y"), Value::U64(w.y.max(0) as u64)),
                    (String::from("w"), Value::U64(u64::from(w.w))),
                    (String::from("h"), Value::U64(u64::from(w.h))),
                    (String::from("active"), Value::Bool(w.active)),
                    (String::from("visible"), Value::Bool(w.visible)),
                ])
            })
            .collect();
        let payload = Value::Map(vec![(String::from("windows"), Value::List(items))]);
        Ok((None, payload, String::from("service:ui")))
    }

    pub(super) fn exec_ui_open(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let title = match req.arg("title") {
            Some(Value::Str(s)) => s.as_str(),
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "missing_title",
                ));
            }
        };
        let x = require_i32_arg(req, "x")?;
        let y = require_i32_arg(req, "y")?;
        let w = require_u32_arg(req, "w")?;
        let h = require_u32_arg(req, "h")?;
        let raw_flags = match req.arg("flags") {
            None | Some(Value::Null) => 0u8,
            Some(Value::U64(v)) => u8::try_from(*v)
                .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_flags"))?,
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_flags",
                ));
            }
        };
        let flags = if caller.is_admin {
            raw_flags
        } else {
            raw_flags & !ADMIN_ONLY_WIN_FLAGS
        };

        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let window_id = ui
            .open_window_with_flags(caller.subject.pid, title, x, y, w, h, flags)
            .map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![(
            String::from("window_id"),
            Value::U64(u64::from(window_id)),
        )]);
        Ok((None, payload, format!("ui:window:{window_id}")))
    }

    pub(super) fn exec_ui_activate(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let window_id = require_window_id_arg(req)?;
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        ui.activate_window(window_id)
            .map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![(String::from("activated"), Value::Bool(true))]);
        Ok((None, payload, format!("ui:window:{window_id}")))
    }

    pub(super) fn exec_ui_close(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let window_id = require_window_id_arg(req)?;
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        ui.close_window(window_id, caller.subject.pid, caller.is_admin)
            .map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![(String::from("closed"), Value::Bool(true))]);
        Ok((None, payload, format!("ui:window:{window_id}")))
    }

    pub(super) fn exec_ui_set_scene(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let window_id = require_window_id_arg(req)?;
        let raw_nodes = match req.arg("nodes") {
            Some(Value::List(list)) => list.as_slice(),
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "missing_nodes",
                ));
            }
        };
        let mut nodes = Vec::with_capacity(raw_nodes.len());
        for item in raw_nodes {
            nodes.push(parse_ui_node(item)?);
        }

        let raw_cmds = match req.arg("cmds") {
            None | Some(Value::Null) => &[][..],
            Some(Value::List(list)) => list.as_slice(),
            _ => return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_cmds")),
        };
        let mut cmds = Vec::with_capacity(raw_cmds.len());
        for item in raw_cmds {
            cmds.push(parse_ui_cmd(item)?);
        }

        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let res = ui
            .set_scene(
                window_id,
                caller.subject.pid,
                caller.is_admin,
                &nodes,
                &cmds,
            )
            .map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![
            (String::from("ok"), Value::Bool(true)),
            (
                String::from("replaced_chars"),
                Value::U64(res.replaced_chars),
            ),
            (String::from("blits"), Value::U64(res.blits)),
        ]);
        Ok((None, payload, format!("ui:window:{window_id}")))
    }

    pub(super) fn exec_ui_present_surface(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let window_id = require_window_id_arg(req)?;
        let width = require_u32_arg(req, "width")?;
        let height = require_u32_arg(req, "height")?;
        let stride = match req.arg("stride") {
            None | Some(Value::Null) => width,
            Some(Value::U64(v)) => u32::try_from(*v)
                .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_stride"))?,
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_stride",
                ));
            }
        };
        let scale = match req.arg("scale") {
            None | Some(Value::Null) => 1u32,
            Some(Value::U64(v)) if (1..=4).contains(v) => *v as u32,
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_scale",
                ));
            }
        };
        let argb = match req.arg("argb") {
            Some(Value::Bytes(bytes)) if !bytes.is_empty() => bytes.as_slice(),
            _ => {
                return Err(ExecFailure::with_detail(RBusError::Invalid, "missing_argb"));
            }
        };
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let blits = ui
            .present_surface(
                window_id,
                caller.subject.pid,
                caller.is_admin,
                width,
                height,
                stride,
                scale,
                argb,
            )
            .map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![
            (String::from("ok"), Value::Bool(true)),
            (String::from("width"), Value::U64(u64::from(width))),
            (String::from("height"), Value::U64(u64::from(height))),
            (String::from("blits"), Value::U64(blits)),
        ]);
        Ok((None, payload, format!("ui:window:{window_id}")))
    }

    pub(super) fn exec_ui_present_surface_rect(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        const MAX_RECT_TILE_BYTES: usize = 65_536;
        let window_id = require_window_id_arg(req)?;
        let dst_x = require_u32_arg(req, "dst_x")?;
        let dst_y = require_u32_arg(req, "dst_y")?;
        let width = require_u32_arg(req, "width")?;
        let height = require_u32_arg(req, "height")?;
        if width == 0 || height == 0 {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_rect_dimensions",
            ));
        }
        let reset = match req.arg("reset") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_reset",
                ));
            }
        };
        let commit = match req.arg("commit") {
            None | Some(Value::Null) => true,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_commit",
                ));
            }
        };
        let argb = match req.arg("argb") {
            Some(Value::Bytes(bytes)) if !bytes.is_empty() => bytes.as_slice(),
            _ => {
                return Err(ExecFailure::with_detail(RBusError::Invalid, "missing_argb"));
            }
        };
        let expected_bytes = (width as usize)
            .checked_mul(height as usize)
            .and_then(|px| px.checked_mul(4))
            .ok_or_else(|| ExecFailure::with_detail(RBusError::TooLarge, "rect_overflow"))?;
        if expected_bytes > MAX_RECT_TILE_BYTES || argb.len() > MAX_RECT_TILE_BYTES {
            return Err(ExecFailure::with_detail(
                RBusError::TooLarge,
                "tile_too_large",
            ));
        }
        if argb.len() != expected_bytes {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "argb_length_mismatch",
            ));
        }
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let blits = ui
            .present_surface_rect(
                window_id,
                caller.subject.pid,
                caller.is_admin,
                dst_x,
                dst_y,
                width,
                height,
                reset,
                commit,
                argb,
            )
            .map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![
            (String::from("ok"), Value::Bool(true)),
            (String::from("dst_x"), Value::U64(u64::from(dst_x))),
            (String::from("dst_y"), Value::U64(u64::from(dst_y))),
            (String::from("width"), Value::U64(u64::from(width))),
            (String::from("height"), Value::U64(u64::from(height))),
            (String::from("reset"), Value::Bool(reset)),
            (String::from("committed"), Value::Bool(commit)),
            (String::from("blits"), Value::U64(blits)),
        ]);
        Ok((None, payload, format!("ui:window:{window_id}")))
    }

    pub(super) fn exec_ui_tree(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let window_id = require_window_id_arg(req)?;
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let nodes = ui.get_tree(window_id).map_err(ExecFailure::from_ui)?;
        let items = nodes
            .into_iter()
            .map(|n| {
                Value::Map(vec![
                    (String::from("id"), Value::U64(u64::from(n.id))),
                    (String::from("role"), Value::Str(n.role)),
                    (String::from("name"), Value::Str(n.name)),
                    (String::from("text"), Value::Str(n.text)),
                    (String::from("value"), Value::Str(n.value)),
                    (String::from("href"), Value::Str(n.href)),
                    (String::from("focused"), Value::Bool(n.focused)),
                    (String::from("x"), Value::U64(n.x.max(0) as u64)),
                    (String::from("y"), Value::U64(n.y.max(0) as u64)),
                    (String::from("w"), Value::U64(u64::from(n.w))),
                    (String::from("h"), Value::U64(u64::from(n.h))),
                    (
                        String::from("actions"),
                        Value::List(n.actions.into_iter().map(Value::Str).collect()),
                    ),
                    (
                        String::from("children"),
                        Value::List(
                            n.children
                                .into_iter()
                                .map(|c| Value::U64(u64::from(c)))
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect();
        let payload = Value::Map(vec![
            (String::from("window_id"), Value::U64(u64::from(window_id))),
            (String::from("nodes"), Value::List(items)),
        ]);
        Ok((None, payload, format!("ui:window:{window_id}")))
    }

    pub(super) fn exec_ui_action(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let window_id = require_window_id_arg(req)?;
        let node_id = require_u32_arg(req, "node_id")?;
        let action = require_str_arg(req, "action")?;
        let arg = match req.arg("arg") {
            None | Some(Value::Null) => "",
            Some(Value::Str(s)) => s.as_str(),
            _ => return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_arg")),
        };

        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let queued = ui
            .dispatch_action_with_admin(window_id, node_id, action, arg, caller.is_admin)
            .map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![
            (String::from("ok"), Value::Bool(true)),
            (String::from("queued"), Value::U64(queued)),
        ]);
        Ok((None, payload, ui_action_label(window_id, node_id, action)))
    }

    pub(super) fn exec_ui_poll_event(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let window_id = require_window_id_arg(req)?;
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let ev = ui
            .poll_event(window_id, caller.subject.pid, caller.is_admin)
            .map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![
            (String::from("has_event"), Value::Bool(ev.has_event)),
            (String::from("node_id"), Value::U64(u64::from(ev.node_id))),
            (String::from("action"), Value::Str(ev.action)),
            (String::from("arg"), Value::Str(ev.arg)),
            (
                String::from("origin"),
                Value::Str(String::from(ev.origin.as_str())),
            ),
            (
                String::from("is_hardware"),
                Value::Bool(ev.origin == crate::ui_client::UiInputOrigin::Hardware),
            ),
            (
                String::from("synthetic_admin"),
                Value::Bool(ev.synthetic_admin),
            ),
        ]);
        Ok((None, payload, format!("ui:window:{window_id}")))
    }

    pub(super) fn exec_ui_capture(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let window_id = require_window_id_arg(req)?;
        let x = require_i32_arg(req, "x")?;
        let y = require_i32_arg(req, "y")?;
        let w = require_u32_arg(req, "w")?;
        let h = require_u32_arg(req, "h")?;

        let (auth_x, auth_y, auth_w, auth_h) = if caller.is_admin {
            (
                require_i32_arg(req, "auth_x")?,
                require_i32_arg(req, "auth_y")?,
                require_u32_arg(req, "auth_w")?,
                require_u32_arg(req, "auth_h")?,
            )
        } else {
            let ui = self.ui.as_deref_mut().ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable")
            })?;
            let win = ui
                .list_windows()
                .map_err(ExecFailure::from_ui)?
                .into_iter()
                .find(|win| win.id == window_id)
                .ok_or_else(|| ExecFailure::from_err(RBusError::NotFound))?;
            if self.admin_pids.contains(&win.owner_pid) {
                return Err(ExecFailure::with_detail(RBusError::Denied, "admin_window"));
            }
            if win.owner_pid != caller.subject.pid {
                return Err(ExecFailure {
                    error: RBusError::Denied,
                    detail: "capture_unauthorized",
                    new_version: None,
                    payload: Value::Str(String::from("capture_unauthorized")),
                });
            }
            if w == 0 || h == 0 {
                return Err(ExecFailure {
                    error: RBusError::Denied,
                    detail: "capture_out_of_bounds",
                    new_version: None,
                    payload: Value::Str(String::from("capture_out_of_bounds")),
                });
            }
            let wx0 = i64::from(win.x);
            let wy0 = i64::from(win.y);
            let wx1 = wx0 + i64::from(win.w);
            let wy1 = wy0 + i64::from(win.h);
            let rx0 = i64::from(x);
            let ry0 = i64::from(y);
            let rx1 = rx0 + i64::from(w);
            let ry1 = ry0 + i64::from(h);
            if rx0 < wx0 || ry0 < wy0 || rx1 > wx1 || ry1 > wy1 {
                return Err(ExecFailure {
                    error: RBusError::Denied,
                    detail: "capture_unauthorized",
                    new_version: None,
                    payload: Value::Str(String::from("capture_unauthorized")),
                });
            }
            (win.x, win.y, win.w, win.h)
        };

        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let cap = ui
            .capture(window_id, auth_x, auth_y, auth_w, auth_h, x, y, w, h)
            .map_err(|err| {
                if err.rbus_error == RBusError::Denied
                    && matches!(err.detail, "capture_unauthorized" | "capture_out_of_bounds")
                {
                    ExecFailure {
                        error: RBusError::Denied,
                        detail: err.detail,
                        new_version: None,
                        payload: Value::Str(String::from(err.detail)),
                    }
                } else {
                    ExecFailure::from_ui(err)
                }
            })?;
        let payload = Value::Map(vec![
            (String::from("width"), Value::U64(u64::from(cap.width))),
            (String::from("height"), Value::U64(u64::from(cap.height))),
            (String::from("hash"), Value::U64(cap.hash)),
            (
                String::from("non_bg_pixels"),
                Value::U64(u64::from(cap.non_bg_pixels)),
            ),
            (
                String::from("distinct_colors"),
                Value::U64(u64::from(cap.distinct_colors)),
            ),
        ]);
        Ok((None, payload, format!("ui:window:{window_id}")))
    }
}

/// Names the exact effect of a `ui.action` call. The argument is left out because it may hold
/// text typed into the caller's own window and this label reaches the audit log.
pub(super) fn ui_action_label(window_id: u32, node_id: u32, action: &str) -> String {
    format!("ui:window:{window_id}/node:{node_id}/{action}")
}

pub(super) fn require_window_id_arg(req: &CallRequest) -> Result<u32, ExecFailure> {
    match req.arg("window_id") {
        Some(Value::U64(n)) => u32::try_from(*n)
            .ok()
            .filter(|&id| id != 0)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_window_id")),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "missing_window_id",
        )),
    }
}

pub(super) fn require_u32_arg(req: &CallRequest, key: &str) -> Result<u32, ExecFailure> {
    match req.arg(key) {
        Some(Value::U64(n)) => u32::try_from(*n)
            .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_argument")),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "missing_argument",
        )),
    }
}

pub(super) fn require_i32_arg(req: &CallRequest, key: &str) -> Result<i32, ExecFailure> {
    match req.arg(key) {
        Some(Value::U64(n)) => i32::try_from(*n)
            .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_argument")),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "missing_argument",
        )),
    }
}

pub(super) fn map_opt_str(map: &Value, key: &str) -> Result<String, ExecFailure> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::Str(s)) => Ok(s.clone()),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_field",
        )),
    }
}

pub(super) fn map_opt_i32(map: &Value, key: &str) -> Result<i32, ExecFailure> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(0),
        Some(Value::U64(n)) => i32::try_from(*n)
            .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_field")),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_field",
        )),
    }
}

pub(super) fn map_opt_u32(map: &Value, key: &str) -> Result<u32, ExecFailure> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(0),
        Some(Value::U64(n)) => u32::try_from(*n)
            .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_field")),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_field",
        )),
    }
}

pub(super) fn map_req_i32(map: &Value, key: &str) -> Result<i32, ExecFailure> {
    match map.get(key) {
        Some(Value::U64(n)) => i32::try_from(*n)
            .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_field")),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "missing_field",
        )),
    }
}

pub(super) fn map_req_u32(map: &Value, key: &str) -> Result<u32, ExecFailure> {
    match map.get(key) {
        Some(Value::U64(n)) => u32::try_from(*n)
            .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_field")),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "missing_field",
        )),
    }
}

pub(super) fn parse_ui_node(val: &Value) -> Result<UiNode, ExecFailure> {
    if val.as_map().is_none() {
        return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_node"));
    }
    let id = map_req_u32(val, "id")?;
    let role = match val.get("role") {
        Some(Value::Str(s)) if !s.is_empty() => s.clone(),
        _ => return Err(ExecFailure::with_detail(RBusError::Invalid, "missing_role")),
    };
    let name = map_opt_str(val, "name")?;
    let text = map_opt_str(val, "text")?;
    let value = map_opt_str(val, "value")?;
    let href = map_opt_str(val, "href")?;
    let focused = match val.get("focused") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        _ => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_field",
            ));
        }
    };
    let x = map_opt_i32(val, "x")?;
    let y = map_opt_i32(val, "y")?;
    let w = map_opt_u32(val, "w")?;
    let h = map_opt_u32(val, "h")?;

    let mut actions = Vec::new();
    match val.get("actions") {
        None | Some(Value::Null) => {}
        Some(Value::List(items)) => {
            actions.reserve(items.len());
            for item in items {
                match item {
                    Value::Str(s) => actions.push(s.clone()),
                    _ => {
                        return Err(ExecFailure::with_detail(
                            RBusError::Invalid,
                            "invalid_actions",
                        ));
                    }
                }
            }
        }
        _ => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_actions",
            ));
        }
    }

    let mut children = Vec::new();
    match val.get("children") {
        None | Some(Value::Null) => {}
        Some(Value::List(items)) => {
            children.reserve(items.len());
            for item in items {
                match item {
                    Value::U64(n) => {
                        let cid = u32::try_from(*n).map_err(|_| {
                            ExecFailure::with_detail(RBusError::Invalid, "invalid_children")
                        })?;
                        children.push(cid);
                    }
                    _ => {
                        return Err(ExecFailure::with_detail(
                            RBusError::Invalid,
                            "invalid_children",
                        ));
                    }
                }
            }
        }
        _ => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_children",
            ));
        }
    }

    Ok(UiNode {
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
    })
}

pub(super) fn parse_ui_cmd(val: &Value) -> Result<UiSceneCmd, ExecFailure> {
    if val.as_map().is_none() {
        return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_cmd"));
    }
    let kind = match val.get("kind") {
        Some(Value::Str(s)) => s.as_str(),
        _ => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "missing_cmd_kind",
            ));
        }
    };
    match kind {
        "fill_rect" => Ok(UiSceneCmd::FillRect {
            x: map_req_i32(val, "x")?,
            y: map_req_i32(val, "y")?,
            w: map_req_u32(val, "w")?,
            h: map_req_u32(val, "h")?,
            color: map_req_u32(val, "color")?,
        }),
        "border" => Ok(UiSceneCmd::Border {
            x: map_req_i32(val, "x")?,
            y: map_req_i32(val, "y")?,
            w: map_req_u32(val, "w")?,
            h: map_req_u32(val, "h")?,
            color: map_req_u32(val, "color")?,
        }),
        "text" | "text_scaled" | "text_mono" => {
            let text = match val.get("text") {
                Some(Value::Str(s)) => s.clone(),
                _ => {
                    return Err(ExecFailure::with_detail(RBusError::Invalid, "missing_text"));
                }
            };
            let is_mono = kind == "text_mono"
                || matches!(val.get("font"), Some(Value::Str(f)) if f == "mono");
            let scale = val
                .get("scale")
                .and_then(Value::as_u64)
                .map(|s| s.clamp(1, 3) as u8)
                .unwrap_or(if kind == "text_scaled" { 2 } else { 1 });
            if is_mono {
                Ok(UiSceneCmd::TextMono {
                    x: map_req_i32(val, "x")?,
                    y: map_req_i32(val, "y")?,
                    color: map_req_u32(val, "color")?,
                    text,
                })
            } else if scale > 1 {
                Ok(UiSceneCmd::TextScaled {
                    x: map_req_i32(val, "x")?,
                    y: map_req_i32(val, "y")?,
                    color: map_req_u32(val, "color")?,
                    scale,
                    text,
                })
            } else {
                Ok(UiSceneCmd::Text {
                    x: map_req_i32(val, "x")?,
                    y: map_req_i32(val, "y")?,
                    color: map_req_u32(val, "color")?,
                    text,
                })
            }
        }
        "image" => {
            let x = map_req_i32(val, "x")?;
            let y = map_req_i32(val, "y")?;
            let w = map_req_u32(val, "w")?;
            let h = map_req_u32(val, "h")?;
            let argb_bytes = match val.get("argb") {
                Some(Value::Bytes(b)) => b.clone(),
                _ => {
                    return Err(ExecFailure::with_detail(RBusError::Invalid, "missing_argb"));
                }
            };
            Ok(UiSceneCmd::Image {
                x,
                y,
                w,
                h,
                argb_bytes,
            })
        }
        "rounded_rect" => Ok(UiSceneCmd::RoundedRect {
            x: map_req_i32(val, "x")?,
            y: map_req_i32(val, "y")?,
            w: map_req_u32(val, "w")?,
            h: map_req_u32(val, "h")?,
            radius: map_req_u16(val, "radius")?,
            color: map_req_u32(val, "color")?,
        }),
        "rounded_border" => Ok(UiSceneCmd::RoundedBorder {
            x: map_req_i32(val, "x")?,
            y: map_req_i32(val, "y")?,
            w: map_req_u32(val, "w")?,
            h: map_req_u32(val, "h")?,
            radius: map_req_u16(val, "radius")?,
            thickness: map_opt_u8_default(val, "thickness", 1)?,
            color: map_req_u32(val, "color")?,
        }),
        "gradient" => Ok(UiSceneCmd::Gradient {
            x: map_req_i32(val, "x")?,
            y: map_req_i32(val, "y")?,
            w: map_req_u32(val, "w")?,
            h: map_req_u32(val, "h")?,
            radius: map_opt_u16_default(val, "radius", 0)?,
            dir: parse_gradient_dir(val)?,
            c0: map_req_u32(val, "c0")?,
            c1: map_req_u32(val, "c1")?,
        }),
        "shadow" => Ok(UiSceneCmd::Shadow {
            x: map_req_i32(val, "x")?,
            y: map_req_i32(val, "y")?,
            w: map_req_u32(val, "w")?,
            h: map_req_u32(val, "h")?,
            radius: map_opt_u16_default(val, "radius", 8)?,
            elevation: parse_shadow_elevation(val)?,
        }),
        "icon" => Ok(UiSceneCmd::Icon {
            x: map_req_i32(val, "x")?,
            y: map_req_i32(val, "y")?,
            size: map_opt_u16_default(val, "size", 16)?,
            icon_id: map_req_u16(val, "icon_id")?,
            color: map_req_u32(val, "color")?,
        }),
        "text_px" => {
            let text = match val.get("text") {
                Some(Value::Str(s)) => s.clone(),
                _ => {
                    return Err(ExecFailure::with_detail(RBusError::Invalid, "missing_text"));
                }
            };
            Ok(UiSceneCmd::TextPx {
                x: map_req_i32(val, "x")?,
                y: map_req_i32(val, "y")?,
                px_size: map_opt_u16_default(val, "px_size", 13)?,
                weight: parse_font_weight(val)?,
                family: parse_font_family(val)?,
                color: map_req_u32(val, "color")?,
                text,
            })
        }
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "unknown_cmd_kind",
        )),
    }
}

fn map_req_u16(map: &Value, key: &str) -> Result<u16, ExecFailure> {
    match map.get(key) {
        Some(Value::U64(n)) => u16::try_from(*n)
            .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_field")),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "missing_field",
        )),
    }
}

fn map_opt_u16_default(map: &Value, key: &str, default: u16) -> Result<u16, ExecFailure> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::U64(n)) => u16::try_from(*n)
            .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_field")),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_field",
        )),
    }
}

fn map_opt_u8_default(map: &Value, key: &str, default: u8) -> Result<u8, ExecFailure> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::U64(n)) => u8::try_from(*n)
            .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_field")),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_field",
        )),
    }
}

fn parse_gradient_dir(map: &Value) -> Result<u8, ExecFailure> {
    match map.get("dir") {
        None | Some(Value::Null) => Ok(0),
        Some(Value::U64(n)) if *n <= 2 => Ok(*n as u8),
        Some(Value::Str(s)) if s.eq_ignore_ascii_case("vertical") => Ok(0),
        Some(Value::Str(s)) if s.eq_ignore_ascii_case("horizontal") => Ok(1),
        Some(Value::Str(s)) if s.eq_ignore_ascii_case("diagonal") => Ok(2),
        _ => Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_dir")),
    }
}

fn parse_shadow_elevation(map: &Value) -> Result<u8, ExecFailure> {
    match map.get("elevation") {
        None | Some(Value::Null) => Ok(0),
        Some(Value::U64(n)) if *n <= 3 => Ok(*n as u8),
        Some(Value::Str(s)) if s.eq_ignore_ascii_case("card") => Ok(0),
        Some(Value::Str(s)) if s.eq_ignore_ascii_case("window") => Ok(1),
        Some(Value::Str(s))
            if s.eq_ignore_ascii_case("active") || s.eq_ignore_ascii_case("active_window") =>
        {
            Ok(2)
        }
        Some(Value::Str(s)) if s.eq_ignore_ascii_case("floating") => Ok(3),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_elevation",
        )),
    }
}

fn parse_font_weight(map: &Value) -> Result<u8, ExecFailure> {
    match map.get("weight") {
        None | Some(Value::Null) => Ok(0),
        Some(Value::U64(n)) if *n <= 2 => Ok(*n as u8),
        Some(Value::Str(s)) if s.eq_ignore_ascii_case("regular") => Ok(0),
        Some(Value::Str(s)) if s.eq_ignore_ascii_case("medium") => Ok(1),
        Some(Value::Str(s)) if s.eq_ignore_ascii_case("bold") => Ok(2),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_weight",
        )),
    }
}

fn parse_font_family(map: &Value) -> Result<u8, ExecFailure> {
    let field = match map.get("family") {
        None | Some(Value::Null) => map.get("font"),
        some => some,
    };
    match field {
        None | Some(Value::Null) => Ok(0),
        Some(Value::U64(n)) if *n <= 1 => Ok(*n as u8),
        Some(Value::Str(s)) if s.eq_ignore_ascii_case("sans") => Ok(0),
        Some(Value::Str(s)) if s.eq_ignore_ascii_case("mono") => Ok(1),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_family",
        )),
    }
}

#[cfg(test)]
mod v5_parse_tests {
    use super::*;

    #[test]
    fn parse_ui_cmd_v5_defaults_and_rejections() {
        let s = |v: &str| Value::Str(String::from(v));
        let rect = |kind: &str, extra: &[(&str, Value)]| {
            let mut m = vec![
                (String::from("kind"), s(kind)),
                (String::from("x"), Value::U64(1)),
                (String::from("y"), Value::U64(2)),
                (String::from("w"), Value::U64(30)),
                (String::from("h"), Value::U64(20)),
            ];
            m.extend(extra.iter().map(|(k, v)| (String::from(*k), v.clone())));
            Value::Map(m)
        };
        assert!(matches!(
            parse_ui_cmd(&rect(
                "rounded_rect",
                &[("radius", Value::U64(6)), ("color", Value::U64(9))]
            )),
            Ok(UiSceneCmd::RoundedRect { radius: 6, .. })
        ));
        assert!(matches!(
            parse_ui_cmd(&rect(
                "rounded_border",
                &[("radius", Value::U64(4)), ("color", Value::U64(1))]
            )),
            Ok(UiSceneCmd::RoundedBorder { thickness: 1, .. })
        ));
        assert!(matches!(
            parse_ui_cmd(&rect(
                "gradient",
                &[
                    ("dir", s("diagonal")),
                    ("c0", Value::U64(1)),
                    ("c1", Value::U64(2))
                ]
            )),
            Ok(UiSceneCmd::Gradient {
                radius: 0,
                dir: 2,
                ..
            })
        ));
        assert!(matches!(
            parse_ui_cmd(&rect("shadow", &[("elevation", s("floating"))])),
            Ok(UiSceneCmd::Shadow {
                radius: 8,
                elevation: 3,
                ..
            })
        ));
        assert!(matches!(
            parse_ui_cmd(&rect(
                "icon",
                &[("icon_id", Value::U64(1)), ("color", Value::U64(1))]
            )),
            Ok(UiSceneCmd::Icon {
                size: 16,
                icon_id: 1,
                ..
            })
        ));
        assert!(matches!(
            parse_ui_cmd(&rect(
                "text_px",
                &[
                    ("weight", s("bold")),
                    ("font", s("mono")),
                    ("color", Value::U64(1)),
                    ("text", s("hi"))
                ]
            )),
            Ok(UiSceneCmd::TextPx {
                px_size: 13,
                weight: 2,
                family: 1,
                ..
            })
        ));
        assert!(parse_ui_cmd(&rect("shadow", &[("elevation", Value::U64(9))])).is_err());
    }

    #[test]
    fn present_surface_rect_rbus_accumulates_commits_checks_auth_and_bounds() {
        use crate::engine::{BOOT_GEN, mock_fs::MockFs};
        use crate::ui_client::{
            CursorInfo, UiBackend, UiCallError, UiCapture, UiEvent, UiInfo, UiInputOrigin,
            UiSceneResult, UiWindowSummary,
        };
        use alloc::boxed::Box;
        use rustic_rbus::{
            ActionMask, AutonomyMode, ConfirmationPolicy, GrantIssuePayload, ResourceScope,
            SubjectId,
        };

        struct TileUiMock {
            owner_pid: u64,
            w: u32,
            h: u32,
            pixels: Vec<u32>,
            blits: u64,
        }

        impl TileUiMock {
            fn new(owner_pid: u64, w: u32, h: u32) -> Self {
                Self {
                    owner_pid,
                    w,
                    h,
                    pixels: vec![0; (w * h) as usize],
                    blits: 1,
                }
            }
        }

        type R<T> = Result<T, UiCallError>;

        impl UiBackend for TileUiMock {
            fn info(&mut self) -> R<UiInfo> {
                Err(UiCallError::new(RBusError::Unsupported, "unused"))
            }
            fn list_windows(&mut self) -> R<Vec<UiWindowSummary>> {
                Ok(Vec::new())
            }
            fn open_window(&mut self, _: u64, _: &str, _: i32, _: i32, _: u32, _: u32) -> R<u32> {
                Ok(1)
            }
            fn activate_window(&mut self, _: u32) -> R<()> {
                Ok(())
            }
            fn close_window(&mut self, _: u32, _: u64, _: bool) -> R<()> {
                Ok(())
            }
            fn set_scene(
                &mut self,
                _: u32,
                _: u64,
                _: bool,
                _: &[UiNode],
                _: &[UiSceneCmd],
            ) -> R<UiSceneResult> {
                Ok(UiSceneResult {
                    replaced_chars: 0,
                    blits: self.blits,
                })
            }
            fn get_tree(&mut self, _: u32) -> R<Vec<UiNode>> {
                Ok(Vec::new())
            }
            fn dispatch_action(&mut self, _: u32, _: u32, _: &str, _: &str) -> R<u64> {
                Ok(0)
            }
            fn poll_event(&mut self, _: u32, _: u64, _: bool) -> R<UiEvent> {
                Ok(UiEvent {
                    has_event: false,
                    node_id: 0,
                    action: String::new(),
                    arg: String::new(),
                    origin: UiInputOrigin::Hardware,
                    synthetic_admin: false,
                })
            }
            fn capture(
                &mut self,
                _: u32,
                _: i32,
                _: i32,
                _: u32,
                _: u32,
                _: i32,
                _: i32,
                _: u32,
                _: u32,
            ) -> R<UiCapture> {
                Err(UiCallError::new(RBusError::Unsupported, "unused"))
            }
            fn cursor(&mut self) -> R<CursorInfo> {
                Err(UiCallError::new(RBusError::Unsupported, "unused"))
            }
            fn resize_window(&mut self, _: u32, w: u32, h: u32) -> R<(u32, u32)> {
                Ok((w, h))
            }
            fn poll_launch(&mut self) -> R<Option<String>> {
                Ok(None)
            }
            fn clipboard_set(&mut self, _: &str) -> R<u64> {
                Ok(0)
            }
            fn clipboard_get(&mut self) -> R<String> {
                Ok(String::new())
            }
            fn present_surface(
                &mut self,
                _: u32,
                _: u64,
                _: bool,
                _: u32,
                _: u32,
                _: u32,
                _: u32,
                _: &[u8],
            ) -> R<u64> {
                Ok(self.blits)
            }
            fn keymap(&mut self, _: Option<&str>) -> R<String> {
                Ok(String::from("us"))
            }
            fn present_surface_rect(
                &mut self,
                wid: u32,
                pid: u64,
                adm: bool,
                dx: u32,
                dy: u32,
                w: u32,
                h: u32,
                reset: bool,
                commit: bool,
                argb: &[u8],
            ) -> R<u64> {
                if wid != 1 {
                    return Err(UiCallError::new(RBusError::NotFound, "not_found"));
                }
                if !adm && pid != self.owner_pid {
                    return Err(UiCallError::new(RBusError::Denied, "unauthorized"));
                }
                if dx.saturating_add(w) > self.w || dy.saturating_add(h) > self.h {
                    return Err(UiCallError::new(RBusError::Denied, "out_of_bounds"));
                }
                if reset {
                    self.pixels.fill(0);
                }
                for row in 0..(h as usize) {
                    for col in 0..(w as usize) {
                        let off = (row * (w as usize) + col) * 4;
                        let px = u32::from_le_bytes(argb[off..off + 4].try_into().unwrap());
                        self.pixels
                            [(dy as usize + row) * (self.w as usize) + (dx as usize + col)] = px;
                    }
                }
                if commit {
                    self.blits += 1;
                }
                Ok(self.blits)
            }
        }

        let ctx = |pid, is_admin| CallerContext {
            subject: SubjectId::new(BOOT_GEN, pid),
            is_admin,
        };
        let (admin, owner, other) = (ctx(1, true), ctx(50, false), ctx(51, false));
        let mut engine = BrokerEngine::new(MockFs::new());
        engine.attach_ui(Box::new(TileUiMock::new(owner.subject.pid, 64, 64)));
        for subject in [owner.subject, other.subject] {
            engine
                .handle_grant_issue(
                    admin,
                    GrantIssuePayload {
                        subject,
                        scope: ResourceScope::Service(String::from("ui")),
                        actions: ActionMask::WRITE,
                        autonomy: AutonomyMode::Delegated,
                        confirmation: ConfirmationPolicy::None,
                        expires_tick: Some(10_000),
                        snapshot_name: None,
                    },
                    1,
                )
                .unwrap();
        }

        let req = |x: u64, y: u64, w: u64, h: u64, rst: bool, cmt: bool, b: Vec<u8>| CallRequest {
            service: String::from("ui"),
            action: String::from("present_surface_rect"),
            resource: String::from("service:ui"),
            args: vec![
                (String::from("window_id"), Value::U64(1)),
                (String::from("dst_x"), Value::U64(x)),
                (String::from("dst_y"), Value::U64(y)),
                (String::from("width"), Value::U64(w)),
                (String::from("height"), Value::U64(h)),
                (String::from("reset"), Value::Bool(rst)),
                (String::from("commit"), Value::Bool(cmt)),
                (String::from("argb"), Value::Bytes(b)),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };

        let r1 = engine.handle_call(owner, &req(0, 0, 4, 4, true, false, vec![0xAA; 64]), 2);
        assert_eq!(r1.status, Ok(()));
        assert_eq!(r1.payload.get("blits"), Some(&Value::U64(1)));
        assert_eq!(r1.payload.get("committed"), Some(&Value::Bool(false)));

        let denied = engine.handle_call(other, &req(8, 8, 4, 4, false, true, vec![0xBB; 64]), 3);
        assert_eq!(denied.status, Err(RBusError::Denied));

        let r2 = engine.handle_call(owner, &req(8, 8, 4, 4, false, true, vec![0xBB; 64]), 4);
        assert_eq!(r2.status, Ok(()));
        assert_eq!(r2.payload.get("blits"), Some(&Value::U64(2)));
        assert_eq!(r2.payload.get("committed"), Some(&Value::Bool(true)));

        let r_adm = engine.handle_call(admin, &req(16, 16, 2, 2, false, true, vec![0xCC; 16]), 5);
        assert_eq!(r_adm.status, Ok(()));
        assert_eq!(r_adm.payload.get("blits"), Some(&Value::U64(3)));

        assert_eq!(
            engine
                .handle_call(owner, &req(0, 0, 4, 4, false, true, vec![0xAA; 60]), 6)
                .status,
            Err(RBusError::Invalid)
        );
        assert_eq!(
            engine
                .handle_call(owner, &req(0, 0, 0, 4, false, true, vec![0xAA; 4]), 7)
                .status,
            Err(RBusError::Invalid)
        );
        assert_eq!(
            engine
                .handle_call(owner, &req(60, 0, 8, 4, false, true, vec![0xAA; 128]), 8)
                .status,
            Err(RBusError::Denied)
        );
    }
}
