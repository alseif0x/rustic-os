// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 `ui.*` desktop shell configuration, telemetry, overlays, tiling, and keymap RPC handlers.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, Value};

use crate::ui_client::{
    SHELL_CFG_MASK_ACCENT, SHELL_CFG_MASK_CONTROLS, SHELL_CFG_MASK_LAYOUT, SHELL_CFG_MASK_THEME,
    SHELL_CFG_MASK_TOPBAR, SHELL_CFG_MASK_WALLPAPER, SHELL_CTRL_QUERY, SHELL_CTRL_SET_DND,
    SHELL_CTRL_SET_OVERLAY, SHELL_CTRL_SET_PERF_HUD, SHELL_CTRL_SET_REDUCED_MOTION,
    SHELL_CTRL_SET_TILING, UiShellConfig, UiShellState, UiShellTelemetry, pack_shell_config_patch,
    parse_drawer_tab, parse_power_profile, parse_shell_accent, parse_shell_controls,
    parse_shell_layout, parse_shell_overlay, parse_shell_theme_opt, parse_shell_topbar,
    parse_shell_wallpaper, parse_tiling_mode,
};

use super::*;

fn m92_act(name: &str, desc: &str, params: &[(&str, ParamType, &str)]) -> ActionDesc {
    ActionDesc {
        name: String::from(name),
        description: String::from(desc),
        required_action: ActionMask::ADMIN,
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
