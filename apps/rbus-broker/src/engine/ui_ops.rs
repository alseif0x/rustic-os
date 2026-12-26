// SPDX-License-Identifier: Apache-2.0
//! `ui.*` semantic compositor RPC handlers and scene node/draw-command parsers.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, Value};

use crate::ui_client::{
    SHELL_CFG_MASK_ACCENT, SHELL_CFG_MASK_CONTROLS, SHELL_CFG_MASK_LAYOUT, SHELL_CFG_MASK_THEME,
    SHELL_CFG_MASK_TOPBAR, SHELL_CFG_MASK_WALLPAPER, SHELL_CTRL_QUERY, SHELL_CTRL_SET_DND,
    SHELL_CTRL_SET_OVERLAY, SHELL_CTRL_SET_PERF_HUD, SHELL_CTRL_SET_REDUCED_MOTION,
    SHELL_CTRL_SET_TILING, UiNode, UiSceneCmd, UiShellConfig, UiShellState, UiShellTelemetry,
    pack_shell_config_patch, parse_drawer_tab, parse_power_profile, parse_shell_accent,
    parse_shell_controls, parse_shell_layout, parse_shell_overlay, parse_shell_theme_opt,
    parse_shell_topbar, parse_shell_wallpaper, parse_tiling_mode,
};

use super::*;

fn m92_act(name: &str, desc: &str, params: &[(&str, ParamType, &str)]) -> ActionDesc {
    ActionDesc {
        name: String::from(name),
        description: String::from(desc),
        required_action: ActionMask::WRITE,
        params: params
            .iter()
            .map(|&(pn, kind, pd)| ParamDesc {
                name: String::from(pn),
                kind,
                required: false,
                description: String::from(pd),
            })
            .collect(),
    }
}

/// Registers M92 `ui.*` live telemetry, shell overlay, and auto-tiling actions.
pub(super) fn ui_m92_action_descs() -> Vec<ActionDesc> {
    use ParamType::{Bool, Str, U64};
    vec![
        m92_act(
            "set_telemetry",
            "Update live Aurora Forge v5 shell telemetry for Control Center, Quick Drawer, and Perf HUD",
            &[
                ("cpu", U64, "CPU utilization percentage (0..=100)"),
                ("ram", U64, "RAM utilization percentage (0..=100)"),
                (
                    "pending_approvals",
                    U64,
                    "Pending approval tickets count (0..=255)",
                ),
                ("fps", U64, "Active compositor frame rate (0..=255)"),
                (
                    "power_profile",
                    Str,
                    "Power profile: powersave|balanced|performance",
                ),
                ("ssh_active", Bool, "Whether sshd is active"),
                ("cow_healthy", Bool, "Whether RusticFS CoW is healthy"),
                ("net_online", Bool, "Whether network stack is online"),
                ("bt_enabled", Bool, "Whether Bluetooth is enabled"),
            ],
        ),
        m92_act(
            "shell_overlay",
            "Query or control Aurora Forge v5 shell overlays, Quick Drawer tab, Perf HUD, DND, and reduced motion",
            &[
                (
                    "overlay",
                    Str,
                    "Overlay: none|control_center|drawer|overview|snap_picker|clipboard",
                ),
                (
                    "tab",
                    Str,
                    "Quick Drawer tab: performance|ai_cow|notifications|focus",
                ),
                ("perf_hud", Bool, "Enable or disable Mini Perf HUD"),
                ("dnd", Bool, "Enable or disable Do Not Disturb"),
                (
                    "reduced_motion",
                    Bool,
                    "Enable or disable reduced motion animations",
                ),
            ],
        ),
        m92_act(
            "tiling",
            "Query, enable, disable, or toggle per-workspace auto-tiling",
            &[(
                "mode",
                Str,
                "Optional tiling mode: on|off|toggle (omit to query)",
            )],
        ),
    ]
}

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
        let flags = match req.arg("flags") {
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

    pub(super) fn exec_ui_keymap(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let layout = match optional_str_arg(req, "layout")? {
            None => None,
            Some("us") => Some("us"),
            Some("es") => Some("es"),
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_keymap",
                ));
            }
        };
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let active = ui.keymap(layout).map_err(ExecFailure::from_ui)?;
        self.keymap = active.clone();
        if layout.is_some() {
            self.persist_settings_kv("keymap", &active);
        }
        let payload = Value::Map(vec![(String::from("keymap"), Value::Str(active))]);
        Ok((None, payload, String::from("service:ui")))
    }

    pub(super) fn exec_ui_shell_config(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let cfg = ui.get_shell_config().map_err(ExecFailure::from_ui)?;
        Ok((None, shell_config_payload(cfg), String::from("service:ui")))
    }

    pub(super) fn exec_ui_set_shell_config(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let mut mask = 0u8;
        let accent = match optional_str_arg(req, "accent")? {
            None => 0,
            Some(s) => {
                mask |= SHELL_CFG_MASK_ACCENT;
                parse_shell_accent(s)
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_accent"))?
            }
        };
        let wallpaper = match optional_str_arg(req, "wallpaper")? {
            None => 0,
            Some(s) => {
                mask |= SHELL_CFG_MASK_WALLPAPER;
                parse_shell_wallpaper(s).ok_or_else(|| {
                    ExecFailure::with_detail(RBusError::Invalid, "invalid_wallpaper")
                })?
            }
        };
        let layout_mode = match optional_str_arg(req, "layout")? {
            None => 0,
            Some(s) => {
                mask |= SHELL_CFG_MASK_LAYOUT;
                parse_shell_layout(s)
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_layout"))?
            }
        };
        let top_bar_mode = match optional_str_arg(req, "topbar")? {
            None => 0,
            Some(s) => {
                mask |= SHELL_CFG_MASK_TOPBAR;
                parse_shell_topbar(s)
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_topbar"))?
            }
        };
        let controls_side = match optional_str_arg(req, "controls")? {
            None => 0,
            Some(s) => {
                mask |= SHELL_CFG_MASK_CONTROLS;
                parse_shell_controls(s).ok_or_else(|| {
                    ExecFailure::with_detail(RBusError::Invalid, "invalid_controls")
                })?
            }
        };
        let theme_opt = match optional_str_arg(req, "theme")? {
            None => 0,
            Some(s) => {
                mask |= SHELL_CFG_MASK_THEME;
                parse_shell_theme_opt(s)
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_theme"))?
            }
        };
        let packed = pack_shell_config_patch(
            accent,
            wallpaper,
            layout_mode,
            top_bar_mode,
            controls_side,
            theme_opt,
            mask,
        );
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let cfg = ui.set_shell_config(packed).map_err(ExecFailure::from_ui)?;
        if theme_opt == 1 || theme_opt == 2 {
            let name = if theme_opt == 1 { "dark" } else { "light" };
            self.theme = String::from(name);
            self.persist_settings_kv("theme", name);
        }
        Ok((None, shell_config_payload(cfg), String::from("service:ui")))
    }

    pub(super) fn exec_ui_set_telemetry(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let mut t = self.shell_telemetry;
        if let Some(v) = opt_u8_bounded(req, "cpu", 100, "invalid_cpu")? {
            t.cpu_pct = v;
        }
        if let Some(v) = opt_u8_bounded(req, "ram", 100, "invalid_ram")? {
            t.ram_pct = v;
        }
        if let Some(v) = opt_u8_bounded(
            req,
            "pending_approvals",
            u8::MAX,
            "invalid_pending_approvals",
        )? {
            t.pending_approvals = v;
        }
        if let Some(v) = opt_u8_bounded(req, "fps", u8::MAX, "invalid_fps")? {
            t.fps = v;
        }
        if let Some(raw) = optional_str_arg(req, "power_profile")? {
            t.power_profile = parse_power_profile(raw).ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Invalid, "invalid_power_profile")
            })?;
        }
        if let Some(b) = opt_bool_arg(req, "ssh_active", "invalid_ssh_active")? {
            t.ssh_active = b;
        }
        if let Some(b) = opt_bool_arg(req, "cow_healthy", "invalid_cow_healthy")? {
            t.cow_healthy = b;
        }
        if let Some(b) = opt_bool_arg(req, "net_online", "invalid_net_online")? {
            t.net_online = b;
        }
        if let Some(b) = opt_bool_arg(req, "bt_enabled", "invalid_bt_enabled")? {
            t.bt_enabled = b;
        }
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        ui.set_shell_telemetry(t.pack_u64())
            .map_err(ExecFailure::from_ui)?;
        self.shell_telemetry = t;
        Ok((None, shell_telemetry_payload(t), String::from("service:ui")))
    }

    pub(super) fn exec_ui_shell_overlay(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let overlay =
            match optional_str_arg(req, "overlay")? {
                None => None,
                Some(raw) => Some(parse_shell_overlay(raw).ok_or_else(|| {
                    ExecFailure::with_detail(RBusError::Invalid, "invalid_overlay")
                })?),
            };
        let tab = match optional_str_arg(req, "tab")? {
            None => None,
            Some(raw) => Some(
                parse_drawer_tab(raw)
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_tab"))?,
            ),
        };
        let perf_hud = opt_bool_arg(req, "perf_hud", "invalid_perf_hud")?;
        let dnd = opt_bool_arg(req, "dnd", "invalid_dnd")?;
        let reduced_motion = opt_bool_arg(req, "reduced_motion", "invalid_reduced_motion")?;

        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let mut st = if overlay.is_none()
            && tab.is_none()
            && perf_hud.is_none()
            && dnd.is_none()
            && reduced_motion.is_none()
        {
            ui.shell_control(SHELL_CTRL_QUERY, 0, 0)
                .map_err(ExecFailure::from_ui)?
        } else {
            UiShellState::default()
        };
        if let Some(rm) = reduced_motion {
            st = ui
                .shell_control(SHELL_CTRL_SET_REDUCED_MOTION, u64::from(rm), 0)
                .map_err(ExecFailure::from_ui)?;
        }
        if overlay.is_some() || tab.is_some() {
            let ov = match overlay {
                Some(o) => o,
                None => {
                    ui.shell_control(SHELL_CTRL_QUERY, 0, 0)
                        .map_err(ExecFailure::from_ui)?
                        .overlay
                }
            };
            let tab_word = tab.map_or(0, |t| u64::from(t) + 1);
            st = ui
                .shell_control(SHELL_CTRL_SET_OVERLAY, u64::from(ov), tab_word)
                .map_err(ExecFailure::from_ui)?;
        }
        if let Some(hud) = perf_hud {
            st = ui
                .shell_control(SHELL_CTRL_SET_PERF_HUD, u64::from(hud), 0)
                .map_err(ExecFailure::from_ui)?;
        }
        if let Some(d) = dnd {
            st = ui
                .shell_control(SHELL_CTRL_SET_DND, u64::from(d), 0)
                .map_err(ExecFailure::from_ui)?;
        }
        Ok((None, shell_state_payload(st), String::from("service:ui")))
    }

    pub(super) fn exec_ui_tiling(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let mode = match optional_str_arg(req, "mode")? {
            None => None,
            Some(raw) => Some(parse_tiling_mode(raw).ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Invalid, "invalid_tiling_mode")
            })?),
        };
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let st = match mode {
            None => ui.shell_control(SHELL_CTRL_QUERY, 0, 0),
            Some(code) => ui.shell_control(SHELL_CTRL_SET_TILING, code, 0),
        }
        .map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![(String::from("tiling"), Value::Bool(st.tiling))]);
        Ok((None, payload, String::from("service:ui")))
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

    pub(super) fn exec_ui_action(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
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
            .dispatch_action(window_id, node_id, action, arg)
            .map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![
            (String::from("ok"), Value::Bool(true)),
            (String::from("queued"), Value::U64(queued)),
        ]);
        Ok((None, payload, format!("ui:window:{window_id}")))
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
        ]);
        Ok((None, payload, format!("ui:window:{window_id}")))
    }

    pub(super) fn exec_ui_capture(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let window_id = require_window_id_arg(req)?;
        let auth_x = require_i32_arg(req, "auth_x")?;
        let auth_y = require_i32_arg(req, "auth_y")?;
        let auth_w = require_u32_arg(req, "auth_w")?;
        let auth_h = require_u32_arg(req, "auth_h")?;
        let x = require_i32_arg(req, "x")?;
        let y = require_i32_arg(req, "y")?;
        let w = require_u32_arg(req, "w")?;
        let h = require_u32_arg(req, "h")?;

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

fn shell_config_payload(cfg: UiShellConfig) -> Value {
    Value::Map(vec![
        (
            String::from("accent"),
            Value::Str(String::from(cfg.accent_str())),
        ),
        (
            String::from("wallpaper"),
            Value::Str(String::from(cfg.wallpaper_str())),
        ),
        (
            String::from("layout"),
            Value::Str(String::from(cfg.layout_str())),
        ),
        (
            String::from("topbar"),
            Value::Str(String::from(cfg.topbar_str())),
        ),
        (
            String::from("controls"),
            Value::Str(String::from(cfg.controls_str())),
        ),
    ])
}

fn shell_telemetry_payload(t: UiShellTelemetry) -> Value {
    Value::Map(vec![
        (String::from("cpu"), Value::U64(u64::from(t.cpu_pct))),
        (String::from("ram"), Value::U64(u64::from(t.ram_pct))),
        (
            String::from("pending_approvals"),
            Value::U64(u64::from(t.pending_approvals)),
        ),
        (String::from("fps"), Value::U64(u64::from(t.fps))),
        (
            String::from("power_profile"),
            Value::Str(String::from(t.power_profile_str())),
        ),
        (String::from("ssh_active"), Value::Bool(t.ssh_active)),
        (String::from("cow_healthy"), Value::Bool(t.cow_healthy)),
        (String::from("net_online"), Value::Bool(t.net_online)),
        (String::from("bt_enabled"), Value::Bool(t.bt_enabled)),
    ])
}

fn shell_state_payload(st: UiShellState) -> Value {
    Value::Map(vec![
        (
            String::from("overlay"),
            Value::Str(String::from(st.overlay_str())),
        ),
        (
            String::from("tab"),
            Value::Str(String::from(st.drawer_tab_str())),
        ),
        (String::from("tiling"), Value::Bool(st.tiling)),
        (String::from("perf_hud"), Value::Bool(st.perf_hud)),
        (String::from("dnd"), Value::Bool(st.dnd)),
        (
            String::from("reduced_motion"),
            Value::Bool(st.reduced_motion),
        ),
    ])
}

fn opt_u8_bounded(
    req: &CallRequest,
    key: &str,
    max: u8,
    detail: &'static str,
) -> Result<Option<u8>, ExecFailure> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::U64(v)) if *v <= u64::from(max) => Ok(Some(*v as u8)),
        _ => Err(ExecFailure::with_detail(RBusError::Invalid, detail)),
    }
}

fn opt_bool_arg(
    req: &CallRequest,
    key: &str,
    detail: &'static str,
) -> Result<Option<bool>, ExecFailure> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        _ => Err(ExecFailure::with_detail(RBusError::Invalid, detail)),
    }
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
}
