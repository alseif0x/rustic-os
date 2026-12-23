// SPDX-License-Identifier: Apache-2.0
//! First-party `sys` `RBus` service coordinating Live hardware discovery,
//! graphical OS installation plans/progress, and authorized power actions.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{
    ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, SchemaRegistry,
    ServiceDesc, Value,
};

use crate::engine::{
    BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, require_str_arg,
};

fn p(name: &str, kind: ParamType, required: bool, description: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(description),
    }
}

/// In-memory installation & hardware inventory state held strictly in RAM inside `rbus-broker`.
#[derive(Clone, Debug)]
pub(crate) struct SysState {
    pub hw_summary: String,
    pub pending_install_plan: Option<String>,
    pub install_state: String,
    pub install_percent: u64,
    pub install_message: String,
    pub pending_power: Option<String>,
}

impl Default for SysState {
    fn default() -> Self {
        Self::new()
    }
}

impl SysState {
    pub fn new() -> Self {
        Self {
            hw_summary: String::new(),
            pending_install_plan: None,
            install_state: String::from("idle"),
            install_percent: 0,
            install_message: String::from("Ready"),
            pending_power: None,
        }
    }
}

/// Registers the first-party `sys` service in `registry`.
pub(crate) fn register_sys_schema(registry: &mut SchemaRegistry) {
    registry.register(ServiceDesc {
        name: String::from("sys"),
        version: String::from("0.1.0"),
        description: String::from(
            "System hardware probe inventory, graphical OS installer coordination, and power control",
        ),
        actions: vec![
            ActionDesc {
                name: String::from("hw_info"),
                description: String::from(
                    "Read detected disks, active Ring-3 drivers, and installer status",
                ),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("install_start"),
                description: String::from(
                    "Queue an in-RAM installation plan for supervisor to execute via /bin/installer.elf",
                ),
                required_action: ActionMask::WRITE,
                params: vec![p(
                    "plan",
                    ParamType::Str,
                    true,
                    "Line-oriented installation configuration key=value document",
                )],
            },
            ActionDesc {
                name: String::from("install_status"),
                description: String::from("Query live installation phase, percentage, and message"),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("power"),
                description: String::from("Request clean ACPI reboot or poweroff"),
                required_action: ActionMask::WRITE,
                params: vec![p(
                    "action",
                    ParamType::Str,
                    true,
                    "Requested power action: 'reboot' or 'poweroff'",
                )],
            },
            ActionDesc {
                name: String::from("set_hw"),
                description: String::from("Admin: publish probed hardware and disk inventory"),
                required_action: ActionMask::ADMIN,
                params: vec![p(
                    "summary",
                    ParamType::Str,
                    true,
                    "Line-oriented hardware inventory string",
                )],
            },
            ActionDesc {
                name: String::from("poll_control"),
                description: String::from(
                    "Admin: consume pending install plan or power action for supervisor",
                ),
                required_action: ActionMask::ADMIN,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("set_progress"),
                description: String::from("Admin: update live installer progress state"),
                required_action: ActionMask::ADMIN,
                params: vec![
                    p("state", ParamType::Str, true, "idle|running|done|failed"),
                    p("percent", ParamType::U64, true, "Progress percentage 0..=100"),
                    p("message", ParamType::Str, true, "Human-readable status line"),
                ],
            },
        ],
    });
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(crate) fn exec_sys_hw_info(&self) -> Result<ExecSuccess, ExecFailure> {
        let payload = Value::Map(vec![
            (
                String::from("hw_summary"),
                Value::Str(self.sys.hw_summary.clone()),
            ),
            (
                String::from("install_state"),
                Value::Str(self.sys.install_state.clone()),
            ),
            (
                String::from("install_percent"),
                Value::U64(self.sys.install_percent),
            ),
            (
                String::from("install_message"),
                Value::Str(self.sys.install_message.clone()),
            ),
        ]);
        Ok((None, payload, String::from("service:sys")))
    }

    pub(crate) fn exec_sys_install_start(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let plan = require_str_arg(req, "plan")?;
        if plan.is_empty() || plan.len() > 4096 {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_install_plan",
            ));
        }
        if self.sys.install_state == "running" {
            return Err(ExecFailure::with_detail(
                RBusError::Conflict,
                "install_already_running",
            ));
        }
        self.sys.pending_install_plan = Some(String::from(plan));
        self.sys.install_state = String::from("running");
        self.sys.install_percent = 5;
        self.sys.install_message = String::from("Starting RusticOS installer...");
        let payload = Value::Map(vec![
            (String::from("queued"), Value::Bool(true)),
            (
                String::from("state"),
                Value::Str(self.sys.install_state.clone()),
            ),
            (
                String::from("percent"),
                Value::U64(self.sys.install_percent),
            ),
        ]);
        Ok((None, payload, String::from("service:sys")))
    }

    pub(crate) fn exec_sys_install_status(&self) -> Result<ExecSuccess, ExecFailure> {
        let payload = Value::Map(vec![
            (
                String::from("state"),
                Value::Str(self.sys.install_state.clone()),
            ),
            (
                String::from("percent"),
                Value::U64(self.sys.install_percent),
            ),
            (
                String::from("message"),
                Value::Str(self.sys.install_message.clone()),
            ),
        ]);
        Ok((None, payload, String::from("service:sys")))
    }

    pub(crate) fn exec_sys_power(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let action = require_str_arg(req, "action")?;
        if !matches!(action, "reboot" | "poweroff") {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_power_action",
            ));
        }
        self.sys.pending_power = Some(String::from(action));
        let payload = Value::Map(vec![
            (String::from("accepted"), Value::Bool(true)),
            (String::from("action"), Value::Str(String::from(action))),
        ]);
        Ok((None, payload, String::from("service:sys")))
    }

    pub(crate) fn exec_sys_set_hw(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        let summary = require_str_arg(req, "summary")?;
        if summary.len() > 4096 {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "hw_summary_too_large",
            ));
        }
        self.sys.hw_summary = String::from(summary);
        let payload = Value::Map(vec![(String::from("ok"), Value::Bool(true))]);
        Ok((None, payload, String::from("service:sys")))
    }

    pub(crate) fn exec_sys_poll_control(
        &mut self,
        caller: CallerContext,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        let plan = self.sys.pending_install_plan.take();
        let power = self.sys.pending_power.take();
        let payload = Value::Map(vec![
            (String::from("has_install"), Value::Bool(plan.is_some())),
            (String::from("plan"), Value::Str(plan.unwrap_or_default())),
            (
                String::from("power_action"),
                Value::Str(power.unwrap_or_default()),
            ),
        ]);
        Ok((None, payload, String::from("service:sys")))
    }

    pub(crate) fn exec_sys_set_progress(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        let state = require_str_arg(req, "state")?;
        if !matches!(state, "idle" | "running" | "done" | "failed") {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_install_state",
            ));
        }
        let percent = req
            .arg("percent")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .min(100);
        let message = require_str_arg(req, "message")?;
        self.sys.install_state = String::from(state);
        self.sys.install_percent = percent;
        self.sys.install_message = String::from(message);
        let payload = Value::Map(vec![(String::from("ok"), Value::Bool(true))]);
        Ok((None, payload, String::from("service:sys")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sys_state_defaults_cleanly() {
        let state = SysState::new();
        assert_eq!(state.install_state, "idle");
        assert_eq!(state.install_percent, 0);
        assert!(state.pending_install_plan.is_none());
        assert!(state.pending_power.is_none());
    }
}
