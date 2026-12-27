// SPDX-License-Identifier: Apache-2.0
//! M84 `ui.*` accessibility, HiDPI scaling, multi-monitor, and semantic focus-cycle RBus handlers.

use alloc::{format, string::String, vec, vec::Vec};

use rustic_rbus::{ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, Value};

use crate::ui_client::UiA11yStatus;

use super::ui_ops::require_window_id_arg;
use super::{BrokerEngine, BrokerFs, ExecFailure, ExecSuccess};

fn act(
    name: &str,
    desc: &str,
    mask: ActionMask,
    params: &[(&str, ParamType, bool, &str)],
) -> ActionDesc {
    ActionDesc {
        name: String::from(name),
        description: String::from(desc),
        required_action: mask,
        params: params
            .iter()
            .map(|&(pn, kind, required, pd)| ParamDesc {
                name: String::from(pn),
                kind,
                required,
                description: String::from(pd),
            })
            .collect(),
    }
}

/// Registers M84 `ui.*` accessibility, multi-monitor, HiDPI scale, and focus-cycle actions.
pub(super) fn ui_a11y_action_descs() -> Vec<ActionDesc> {
    use ActionMask as M;
    use ParamType::{Bool, U64};
    vec![
        act(
            "a11y_status",
            "Query accessibility settings, HiDPI scale, screen-reader log count, zero-copy presents, and monitors",
            M::READ,
            &[],
        ),
        act(
            "a11y_config",
            "Configure WCAG high-contrast mode, screen-reader announcements, magnifier (100..=200%), and focus ring",
            M::ADMIN,
            &[
                (
                    "high_contrast",
                    Bool,
                    false,
                    "Enable or disable WCAG AAA high-contrast palette",
                ),
                (
                    "screen_reader",
                    Bool,
                    false,
                    "Enable or disable screen-reader focus announcements",
                ),
                (
                    "magnifier_pct",
                    U64,
                    false,
                    "Magnifier lens zoom percentage (100..=200)",
                ),
                (
                    "focus_ring",
                    Bool,
                    false,
                    "Enable or disable focused semantic node outline ring",
                ),
            ],
        ),
        act(
            "a11y_log",
            "Read recent screen-reader focus announcements from the compositor ring buffer",
            M::ADMIN,
            &[(
                "limit",
                U64,
                false,
                "Maximum recent announcements to return (1..=64, default 16)",
            )],
        ),
        act(
            "focus_next",
            "Cycle keyboard focus forward or backward through a window's focusable SemanticTree nodes",
            M::WRITE,
            &[
                ("window_id", U64, true, "Target window ID"),
                (
                    "reverse",
                    Bool,
                    false,
                    "When true, cycle backward (Shift+Tab order)",
                ),
            ],
        ),
        act(
            "monitors",
            "List active display scanouts or enable/disable the virtual secondary monitor",
            M::READ,
            &[
                (
                    "secondary",
                    Bool,
                    false,
                    "Enable (true) or disable (false) Virtual-1 secondary monitor",
                ),
                (
                    "width",
                    U64,
                    false,
                    "Optional secondary monitor width in pixels",
                ),
                (
                    "height",
                    U64,
                    false,
                    "Optional secondary monitor height in pixels",
                ),
                (
                    "scale_pct",
                    U64,
                    false,
                    "Optional secondary monitor HiDPI scale (100, 150, or 200)",
                ),
            ],
        ),
        act(
            "set_scale",
            "Query or set active desktop HiDPI UI scaling percentage (100, 150, or 200)",
            M::ADMIN,
            &[(
                "scale_pct",
                U64,
                false,
                "Target scale percentage: 100, 150, or 200 (omit to query)",
            )],
        ),
    ]
}

fn a11y_status_payload(st: UiA11yStatus) -> Value {
    Value::Map(vec![
        (String::from("high_contrast"), Value::Bool(st.high_contrast)),
        (String::from("screen_reader"), Value::Bool(st.screen_reader)),
        (String::from("focus_ring"), Value::Bool(st.focus_ring)),
        (
            String::from("magnifier_pct"),
            Value::U64(u64::from(st.magnifier_pct)),
        ),
        (
            String::from("scale_pct"),
            Value::U64(u64::from(st.scale_pct)),
        ),
        (String::from("log_count"), Value::U64(st.log_count)),
        (
            String::from("zero_copy_presents"),
            Value::U64(st.zero_copy_presents),
        ),
        (String::from("monitor_count"), Value::U64(st.monitor_count)),
    ])
}

fn opt_bool_arg(req: &CallRequest, key: &str) -> Result<Option<bool>, ExecFailure> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_argument",
        )),
    }
}

fn opt_u32_arg(req: &CallRequest, key: &str) -> Result<Option<u32>, ExecFailure> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::U64(v)) => u32::try_from(*v)
            .map(Some)
            .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_argument")),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_argument",
        )),
    }
}

fn parse_scale_opt(req: &CallRequest, key: &str) -> Result<Option<u16>, ExecFailure> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::U64(v)) if matches!(*v, 100 | 150 | 200) => Ok(Some(*v as u16)),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_scale",
        )),
    }
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(super) fn exec_ui_a11y_status(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let st = ui.a11y_status().map_err(ExecFailure::from_ui)?;
        Ok((None, a11y_status_payload(st), String::from("service:ui")))
    }

    pub(super) fn exec_ui_a11y_config(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let hc = opt_bool_arg(req, "high_contrast")?;
        let sr = opt_bool_arg(req, "screen_reader")?;
        let fr = opt_bool_arg(req, "focus_ring")?;
        let mag = match req.arg("magnifier_pct") {
            None | Some(Value::Null) => None,
            Some(Value::U64(v)) if (100..=200).contains(v) => Some(*v as u16),
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_magnifier",
                ));
            }
        };
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let st = ui
            .a11y_config(hc, sr, mag, fr)
            .map_err(ExecFailure::from_ui)?;
        Ok((None, a11y_status_payload(st), String::from("service:ui")))
    }

    pub(super) fn exec_ui_a11y_log(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let limit = opt_u32_arg(req, "limit")?.unwrap_or(16).clamp(1, 64);
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let entries = ui.a11y_log(limit).map_err(ExecFailure::from_ui)?;
        let count = entries.len() as u64;
        let items = entries
            .into_iter()
            .map(|e| {
                Value::Map(vec![
                    (String::from("seq"), Value::U64(e.seq)),
                    (
                        String::from("window_id"),
                        Value::U64(u64::from(e.window_id)),
                    ),
                    (String::from("node_id"), Value::U64(u64::from(e.node_id))),
                    (String::from("role"), Value::Str(e.role)),
                    (String::from("name"), Value::Str(e.name)),
                    (String::from("text"), Value::Str(e.text)),
                    (String::from("value"), Value::Str(e.value)),
                    (String::from("announcement"), Value::Str(e.announcement)),
                ])
            })
            .collect();
        let payload = Value::Map(vec![
            (String::from("count"), Value::U64(count)),
            (String::from("entries"), Value::List(items)),
        ]);
        Ok((None, payload, String::from("service:ui")))
    }

    pub(super) fn exec_ui_focus_next(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let window_id = require_window_id_arg(req)?;
        let reverse = opt_bool_arg(req, "reverse")?.unwrap_or(false);
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let res = ui
            .focus_cycle(window_id, reverse)
            .map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![
            (String::from("window_id"), Value::U64(u64::from(window_id))),
            (String::from("has_node"), Value::Bool(res.has_node)),
            (String::from("node_id"), Value::U64(u64::from(res.node_id))),
            (String::from("announcement"), Value::Str(res.announcement)),
            (String::from("blits"), Value::U64(res.blits)),
        ]);
        Ok((None, payload, format!("ui:window:{window_id}")))
    }

    pub(super) fn exec_ui_monitors(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let secondary = opt_bool_arg(req, "secondary")?;
        let width = opt_u32_arg(req, "width")?.unwrap_or(0);
        let height = opt_u32_arg(req, "height")?.unwrap_or(0);
        let scale_pct = parse_scale_opt(req, "scale_pct")?.unwrap_or(0);
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let mons = ui
            .monitors(secondary, width, height, scale_pct)
            .map_err(ExecFailure::from_ui)?;
        let count = mons.len() as u64;
        let items = mons
            .into_iter()
            .map(|m| {
                Value::Map(vec![
                    (String::from("id"), Value::U64(u64::from(m.id))),
                    (String::from("name"), Value::Str(m.name)),
                    (String::from("x"), Value::U64(m.x.max(0) as u64)),
                    (String::from("y"), Value::U64(m.y.max(0) as u64)),
                    (String::from("width"), Value::U64(u64::from(m.width))),
                    (String::from("height"), Value::U64(u64::from(m.height))),
                    (
                        String::from("scale_pct"),
                        Value::U64(u64::from(m.scale_pct)),
                    ),
                    (String::from("primary"), Value::Bool(m.primary)),
                    (String::from("active"), Value::Bool(m.active)),
                ])
            })
            .collect();
        let payload = Value::Map(vec![
            (String::from("count"), Value::U64(count)),
            (String::from("monitors"), Value::List(items)),
        ]);
        Ok((None, payload, String::from("service:ui")))
    }

    pub(super) fn exec_ui_set_scale(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let scale_pct = parse_scale_opt(req, "scale_pct")?;
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let (active, blits) = ui.set_scale(scale_pct).map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![
            (String::from("scale_pct"), Value::U64(u64::from(active))),
            (String::from("blits"), Value::U64(blits)),
        ]);
        Ok((None, payload, String::from("service:ui")))
    }
}
