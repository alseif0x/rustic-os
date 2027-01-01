// SPDX-License-Identifier: Apache-2.0
//! `ui.*` semantic compositor RPC handlers and scene node/draw-command parsers.

use alloc::format;
use alloc::string::String;
use alloc::vec;

use rustic_rbus::{CallRequest, RBusError, Value};

#[cfg(test)]
pub(super) use super::ui_surface_ops::parse_ui_cmd;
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
            (
                String::from("physical_width"),
                Value::U64(u64::from(info.physical_width)),
            ),
            (
                String::from("physical_height"),
                Value::U64(u64::from(info.physical_height)),
            ),
            (
                String::from("display_scale"),
                Value::U64(u64::from(info.display_scale)),
            ),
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
        if !(640..=3840).contains(&width)
            || !(480..=2160).contains(&height)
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
                let is_private = n.actions.iter().any(|a| {
                    a.eq_ignore_ascii_case("password")
                        || a.eq_ignore_ascii_case("secret")
                        || a.eq_ignore_ascii_case("private")
                        || a.eq_ignore_ascii_case("masked")
                        || a.eq_ignore_ascii_case("sensitive")
                });
                let safe_value = if is_private && !n.value.is_empty() {
                    String::from("[REDACTED]")
                } else {
                    n.value
                };
                Value::Map(vec![
                    (String::from("id"), Value::U64(u64::from(n.id))),
                    (String::from("role"), Value::Str(n.role)),
                    (String::from("name"), Value::Str(n.name)),
                    (String::from("text"), Value::Str(n.text)),
                    (String::from("value"), Value::Str(safe_value)),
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
        match req.arg("wait_ticks") {
            None | Some(Value::Null) => {}
            Some(Value::U64(n)) if *n <= 20 => {}
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_wait_ticks",
                ));
            }
        }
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
