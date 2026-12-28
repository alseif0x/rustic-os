// SPDX-License-Identifier: Apache-2.0
//! First-party `sys` hardware inventory, Ring-3 process telemetry, and driver
//! recovery diagnostic actions (`hw_info`, `set_hw`, `telemetry`, `set_telemetry`,
//! `kill_app`, `restart_driver`).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, Value};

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

/// One active Ring-3 process telemetry row including ASLR virtual layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TelemetryProcEntry {
    pub pid: u64,
    pub name: String,
    pub role: String,
    pub killable: bool,
    pub cpu_pct: u64,
    pub stack_top: u64,
    pub heap_base: u64,
    pub load_bias: u64,
}

/// Appends hardware-inventory, process-telemetry, and driver-recovery `sys` action descriptors.
pub(crate) fn register_sys_diag_actions(actions: &mut Vec<ActionDesc>) {
    actions.extend([
        ActionDesc {
            name: String::from("hw_info"),
            description: String::from(
                "Read detected disks, active Ring-3 drivers, and installer status",
            ),
            required_action: ActionMask::READ,
            params: Vec::new(),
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
            name: String::from("telemetry"),
            description: String::from(
                "Read live memory frames, IPC channels, hardware drivers, and Ring-3 process list",
            ),
            required_action: ActionMask::READ,
            params: Vec::new(),
        },
        ActionDesc {
            name: String::from("set_telemetry"),
            description: String::from(
                "Admin: publish live kernel memory stats and active Ring-3 process table",
            ),
            required_action: ActionMask::ADMIN,
            params: vec![
                p(
                    "free_frames",
                    ParamType::U64,
                    true,
                    "Free 4 KiB physical frames",
                ),
                p(
                    "total_frames",
                    ParamType::U64,
                    true,
                    "Observed baseline physical frames",
                ),
                p(
                    "heap_pages",
                    ParamType::U64,
                    true,
                    "Active kernel/user heap pages",
                ),
                p(
                    "ipc_channels",
                    ParamType::U64,
                    true,
                    "Live kernel IPC channels",
                ),
                p(
                    "procs",
                    ParamType::Str,
                    true,
                    "Newline-separated pid|name|role|killable entries",
                ),
                p(
                    "driver_recoveries",
                    ParamType::U64,
                    false,
                    "Total Ring-3 driver watchdog auto-recoveries since boot",
                ),
                p(
                    "last_recovery",
                    ParamType::Str,
                    false,
                    "Summary of most recent driver watchdog recovery",
                ),
                p(
                    "cpu_usage_pct",
                    ParamType::U64,
                    false,
                    "Aggregate SMP CPU utilization percentage (0..=100)",
                ),
                p(
                    "cpu_cores",
                    ParamType::U64,
                    false,
                    "Online SMP CPU core count",
                ),
                p(
                    "cpu_core_pcts",
                    ParamType::Str,
                    false,
                    "Comma-separated per-core SMP CPU utilization percentages (CPU0..CPU5)",
                ),
                p(
                    "aslr_source",
                    ParamType::Str,
                    false,
                    "Kernel Ring-0 ASLR hardware entropy source label",
                ),
                p(
                    "smp_migrations",
                    ParamType::U64,
                    false,
                    "Cumulative SMP load-balancing thread migrations",
                ),
            ],
        },
        ActionDesc {
            name: String::from("kill_app"),
            description: String::from(
                "Admin: request supervisor to safely terminate a non-protected user application PID",
            ),
            required_action: ActionMask::ADMIN,
            params: vec![p(
                "pid",
                ParamType::U64,
                true,
                "Target killable user-application process ID",
            )],
        },
        ActionDesc {
            name: String::from("restart_driver"),
            description: String::from(
                "Admin: fault-inject / hot-restart an isolated Ring-3 hardware driver via supervisor watchdog",
            ),
            required_action: ActionMask::ADMIN,
            params: vec![p(
                "driver",
                ParamType::Str,
                true,
                "Target driver subsystem ('audio' or 'net')",
            )],
        },
    ]);
    crate::trust_center_ops::register_sys_trust_actions(actions);
    crate::trust_inspector::register_sys_inspector_actions(actions);
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(crate) fn exec_sys_hw_info(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let [edition_profile, edition_ai_local] = self.edition_summary_fields();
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
            edition_profile,
            edition_ai_local,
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

    pub(crate) fn exec_sys_telemetry(&self) -> Result<ExecSuccess, ExecFailure> {
        let procs = self
            .sys
            .telemetry_procs
            .iter()
            .map(|p| {
                Value::Map(vec![
                    (String::from("pid"), Value::U64(p.pid)),
                    (String::from("name"), Value::Str(p.name.clone())),
                    (String::from("role"), Value::Str(p.role.clone())),
                    (String::from("killable"), Value::Bool(p.killable)),
                    (String::from("cpu_pct"), Value::U64(p.cpu_pct)),
                    (String::from("stack_top"), Value::U64(p.stack_top)),
                    (String::from("heap_base"), Value::U64(p.heap_base)),
                    (String::from("load_bias"), Value::U64(p.load_bias)),
                ])
            })
            .collect();
        let core_pcts = self
            .sys
            .telemetry_core_pcts
            .iter()
            .map(|&v| Value::U64(v))
            .collect();
        let payload = Value::Map(vec![
            (
                String::from("free_frames"),
                Value::U64(self.sys.telemetry_free_frames),
            ),
            (
                String::from("total_frames"),
                Value::U64(self.sys.telemetry_total_frames),
            ),
            (
                String::from("heap_pages"),
                Value::U64(self.sys.telemetry_heap_pages),
            ),
            (
                String::from("ipc_channels"),
                Value::U64(self.sys.telemetry_ipc_channels),
            ),
            (
                String::from("cpu_usage_pct"),
                Value::U64(self.sys.telemetry_cpu_pct),
            ),
            (
                String::from("cpu_cores"),
                Value::U64(self.sys.telemetry_cpu_cores.max(1)),
            ),
            (String::from("cpu_core_pcts"), Value::List(core_pcts)),
            (
                String::from("aslr_source"),
                Value::Str(self.sys.telemetry_aslr_source.clone()),
            ),
            (
                String::from("smp_migrations"),
                Value::U64(self.sys.telemetry_smp_migrations),
            ),
            (
                String::from("hw_summary"),
                Value::Str(self.sys.hw_summary.clone()),
            ),
            (
                String::from("driver_recoveries"),
                Value::U64(self.sys.driver_recoveries),
            ),
            (
                String::from("last_recovery"),
                Value::Str(self.sys.last_recovery.clone()),
            ),
            (String::from("procs"), Value::List(procs)),
        ]);
        Ok((None, payload, String::from("service:sys")))
    }

    pub(crate) fn exec_sys_set_telemetry(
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
        let free_frames = req.arg("free_frames").and_then(Value::as_u64).unwrap_or(0);
        let total_frames = req
            .arg("total_frames")
            .and_then(Value::as_u64)
            .unwrap_or(free_frames)
            .max(free_frames);
        let heap_pages = req.arg("heap_pages").and_then(Value::as_u64).unwrap_or(0);
        let ipc_channels = req.arg("ipc_channels").and_then(Value::as_u64).unwrap_or(0);
        let raw_procs = require_str_arg(req, "procs")?;
        if raw_procs.len() > 8192 {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "telemetry_procs_too_large",
            ));
        }
        let mut parsed = Vec::new();
        for line in raw_procs.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut parts = trimmed.splitn(8, '|');
            let Some(pid_s) = parts.next() else {
                continue;
            };
            let Some(name) = parts.next() else {
                continue;
            };
            let Some(role) = parts.next() else {
                continue;
            };
            let killable = parts.next() == Some("1");
            let cpu_pct = parts
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0)
                .min(100);
            let stack_top = parts
                .next()
                .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                .unwrap_or(0);
            let heap_base = parts
                .next()
                .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                .unwrap_or(0);
            let load_bias = parts
                .next()
                .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                .unwrap_or(0);
            if let Ok(pid) = pid_s.parse::<u64>()
                && pid > 0
                && parsed.len() < 48
            {
                parsed.push(TelemetryProcEntry {
                    pid,
                    name: String::from(name),
                    role: String::from(role),
                    killable,
                    cpu_pct,
                    stack_top,
                    heap_base,
                    load_bias,
                });
            }
        }
        self.sys.telemetry_free_frames = free_frames;
        self.sys.telemetry_total_frames = total_frames;
        self.sys.telemetry_heap_pages = heap_pages;
        self.sys.telemetry_ipc_channels = ipc_channels;
        self.sys.telemetry_procs = parsed;
        if let Some(cpu_pct) = req.arg("cpu_usage_pct").and_then(Value::as_u64) {
            self.sys.telemetry_cpu_pct = cpu_pct.min(100);
        }
        if let Some(cores) = req.arg("cpu_cores").and_then(Value::as_u64) {
            self.sys.telemetry_cpu_cores = cores.max(1);
        }
        if let Some(csv) = req.arg("cpu_core_pcts").and_then(Value::as_str) {
            let mut pcts = Vec::new();
            for part in csv.split(',').take(6) {
                if let Ok(v) = part.trim().parse::<u64>() {
                    pcts.push(v.min(100));
                }
            }
            self.sys.telemetry_core_pcts = pcts;
        }
        if let Some(src) = req.arg("aslr_source").and_then(Value::as_str)
            && !src.is_empty()
            && src.len() <= 32
        {
            self.sys.telemetry_aslr_source = String::from(src);
        }
        if let Some(mig) = req.arg("smp_migrations").and_then(Value::as_u64) {
            self.sys.telemetry_smp_migrations = mig;
        }
        if let Some(rec) = req.arg("driver_recoveries").and_then(Value::as_u64) {
            self.sys.driver_recoveries = rec;
        }
        if let Some(last) = req.arg("last_recovery").and_then(Value::as_str)
            && last.len() <= 160
        {
            self.sys.last_recovery = String::from(last);
        }
        let payload = Value::Map(vec![(String::from("ok"), Value::Bool(true))]);
        Ok((None, payload, String::from("service:sys")))
    }

    pub(crate) fn exec_sys_restart_driver(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let driver = require_str_arg(req, "driver")?.trim();
        if !matches!(driver, "audio" | "net") {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_driver_target",
            ));
        }
        self.sys.pending_restart_driver = Some(String::from(driver));
        let payload = Value::Map(vec![
            (String::from("accepted"), Value::Bool(true)),
            (String::from("driver"), Value::Str(String::from(driver))),
        ]);
        Ok((None, payload, String::from("service:sys")))
    }

    pub(crate) fn exec_sys_kill_app(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let pid = req
            .arg("pid")
            .and_then(Value::as_u64)
            .filter(|&p| p > 0)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_pid"))?;
        let Some(entry) = self
            .sys
            .telemetry_procs
            .iter()
            .find(|p| p.pid == pid)
            .cloned()
        else {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "process_not_found",
            ));
        };
        if !entry.killable {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "protected_system_process",
            ));
        }
        self.sys.pending_kill_pid = Some(pid);
        let payload = Value::Map(vec![
            (String::from("accepted"), Value::Bool(true)),
            (String::from("pid"), Value::U64(pid)),
            (String::from("name"), Value::Str(entry.name)),
        ]);
        Ok((None, payload, String::from("service:sys")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{BOOT_GEN, BrokerEngine, CallerContext, mock_fs::MockFs};
    use rustic_rbus::{
        AutonomyMode, ConfirmationPolicy, GrantIssuePayload, ResourceScope, SubjectId,
    };

    fn sys_req(action: &str, args: Vec<(String, Value)>) -> CallRequest {
        CallRequest {
            service: String::from("sys"),
            action: String::from(action),
            resource: String::from("service:sys"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        }
    }

    #[test]
    fn sys_telemetry_and_kill_app_enforce_admin_and_protect_system_pids() {
        let mut engine = BrokerEngine::new(MockFs::new());
        let admin = CallerContext {
            subject: SubjectId::new(BOOT_GEN, 2),
            is_admin: true,
        };
        let std_user = CallerContext {
            subject: SubjectId::new(BOOT_GEN, 9),
            is_admin: false,
        };
        engine
            .handle_grant_issue(
                admin,
                GrantIssuePayload {
                    subject: std_user.subject,
                    scope: ResourceScope::service("sys").unwrap(),
                    actions: ActionMask::READ,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: Some(500),
                    snapshot_name: None,
                },
                1,
            )
            .unwrap();

        let set_req = CallRequest {
            service: String::from("sys"),
            action: String::from("set_telemetry"),
            resource: String::from("service:sys"),
            args: vec![
                (String::from("free_frames"), Value::U64(48_000)),
                (String::from("total_frames"), Value::U64(64_000)),
                (String::from("heap_pages"), Value::U64(96)),
                (String::from("ipc_channels"), Value::U64(14)),
                (
                    String::from("procs"),
                    Value::Str(String::from(
                        "27|wasm-run|User App|1\n1|supervisor|System|0\n",
                    )),
                ),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(engine.handle_call(admin, &set_req, 2).status, Ok(()));

        let tel = engine.handle_call(std_user, &sys_req("telemetry", Vec::new()), 3);
        assert_eq!(tel.status, Ok(()));
        assert_eq!(
            tel.payload.get("free_frames").and_then(Value::as_u64),
            Some(48_000)
        );

        let kill_user_app = sys_req("kill_app", vec![(String::from("pid"), Value::U64(27))]);
        assert_eq!(
            engine.handle_call(std_user, &kill_user_app, 4).status,
            Err(RBusError::Denied)
        );

        let kill_sys = sys_req("kill_app", vec![(String::from("pid"), Value::U64(1))]);
        let refused = engine.handle_call(admin, &kill_sys, 5);
        assert_eq!(refused.status, Err(RBusError::Denied));
        assert_eq!(
            refused.payload.get("error").and_then(Value::as_str),
            Some("protected_system_process")
        );

        let ok = engine.handle_call(admin, &kill_user_app, 6);
        assert_eq!(ok.status, Ok(()));
        let poll = engine.handle_call(admin, &sys_req("poll_control", Vec::new()), 7);
        assert_eq!(poll.status, Ok(()));
        assert_eq!(
            poll.payload.get("kill_pid").and_then(Value::as_u64),
            Some(27)
        );
        for app in ["browser", "firefox", "browser-fallback"] {
            let r = engine.handle_call(
                admin,
                &sys_req(
                    "launch_app",
                    vec![(String::from("app"), Value::Str(String::from(app)))],
                ),
                8,
            );
            assert_eq!(r.status, Ok(()));
            assert_eq!(r.payload.get("app").and_then(Value::as_str), Some(app));
        }
        let bad = engine.handle_call(
            admin,
            &sys_req(
                "launch_app",
                vec![(String::from("app"), Value::Str(String::from("chrome")))],
            ),
            9,
        );
        assert_eq!(bad.status, Err(RBusError::Invalid));
    }
}
