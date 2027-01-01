// SPDX-License-Identifier: Apache-2.0
//! First-party `sys` `RBus` service coordinating Live hardware discovery,
//! graphical OS installation plans/progress, and authorized power actions.

use alloc::format;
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
use crate::open_file_ops::PendingOpen;
pub(crate) use crate::sys_diag_ops::TelemetryProcEntry;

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
    pub pending_session_event: Option<String>,
    pub(crate) pending_open: Option<PendingOpen>,
    pub pending_launch_app: Option<String>,
    pub usb_mounted: bool,
    pub pending_usb_eject: bool,
    pub telemetry_free_frames: u64,
    pub telemetry_total_frames: u64,
    pub telemetry_heap_pages: u64,
    pub telemetry_ipc_channels: u64,
    pub telemetry_cpu_pct: u64,
    pub telemetry_cpu_cores: u64,
    pub telemetry_core_pcts: Vec<u64>,
    pub telemetry_aslr_source: String,
    pub telemetry_smp_migrations: u64,
    pub telemetry_procs: Vec<TelemetryProcEntry>,
    pub pending_kill_pid: Option<u64>,
    pub pending_restart_driver: Option<String>,
    pub driver_recoveries: u64,
    pub last_recovery: String,
    pub(crate) supervision: crate::supervision_ops::SupervisionBrokerState,
    pub(crate) resource_policy: crate::resource_policy_ops::ResourcePolicyBrokerState,
    pub(crate) identity: crate::identity_ops::IdentityBrokerState,
    pub(crate) migration: crate::migration_ops::MigrationBrokerState,
    pub(crate) portability: crate::portability_ops::PortabilityBrokerState,
    pub(crate) composable: crate::composable_ops::ComposableBrokerState,
    pub(crate) local_intel: crate::local_intel_ops::LocalIntelBrokerState,
    pub(crate) runtime_twin: crate::runtime_twin_ops::RuntimeTwinBrokerState,
    pub(crate) studio: crate::studio_ops::StudioBrokerState,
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
            pending_session_event: None,
            pending_open: None,
            pending_launch_app: None,
            usb_mounted: false,
            pending_usb_eject: false,
            telemetry_free_frames: 0,
            telemetry_total_frames: 0,
            telemetry_heap_pages: 0,
            telemetry_ipc_channels: 0,
            telemetry_cpu_pct: 0,
            telemetry_cpu_cores: 1,
            telemetry_core_pcts: Vec::new(),
            telemetry_aslr_source: String::from("TSC+SplitMix64"),
            telemetry_smp_migrations: 0,
            telemetry_procs: Vec::new(),
            pending_kill_pid: None,
            pending_restart_driver: None,
            driver_recoveries: 0,
            last_recovery: String::new(),
            supervision: crate::supervision_ops::SupervisionBrokerState::new(),
            resource_policy: crate::resource_policy_ops::ResourcePolicyBrokerState::new(),
            identity: crate::identity_ops::IdentityBrokerState::new(),
            migration: crate::migration_ops::MigrationBrokerState::new(),
            portability: crate::portability_ops::PortabilityBrokerState::new(),
            composable: crate::composable_ops::ComposableBrokerState::new(),
            local_intel: crate::local_intel_ops::LocalIntelBrokerState::new(),
            runtime_twin: crate::runtime_twin_ops::RuntimeTwinBrokerState::new(),
            studio: crate::studio_ops::StudioBrokerState::new(),
        }
    }
}

/// Registers the first-party `sys` service in `registry`.
pub(crate) fn register_sys_schema(registry: &mut SchemaRegistry) {
    let mut actions = vec![
        ActionDesc {
            name: String::from("install_start"),
            description: String::from(
                "Queue an in-RAM installation plan for supervisor to execute via /bin/installer.elf",
            ),
            required_action: ActionMask::ADMIN,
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
            required_action: ActionMask::ADMIN,
            params: vec![p(
                "action",
                ParamType::Str,
                true,
                "Requested power action: 'reboot' or 'poweroff'",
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
                p(
                    "percent",
                    ParamType::U64,
                    true,
                    "Progress percentage 0..=100",
                ),
                p(
                    "message",
                    ParamType::Str,
                    true,
                    "Human-readable status line",
                ),
            ],
        },
        ActionDesc {
            name: String::from("open_file"),
            description: String::from(
                "Request supervisor to open a file path with its associated desktop application",
            ),
            required_action: ActionMask::WRITE,
            params: vec![p(
                "path",
                ParamType::Str,
                true,
                "Absolute file path to open",
            )],
        },
        ActionDesc {
            name: String::from("launch_app"),
            description: String::from(
                "Request supervisor to launch a named desktop application from Spotlight or launcher",
            ),
            required_action: ActionMask::EXEC,
            params: vec![
                p(
                    "app",
                    ParamType::Str,
                    true,
                    "Application identifier (terminal, browser, files, editor, guard, ai, store, sysmon, settings)",
                ),
                p(
                    "path",
                    ParamType::Str,
                    false,
                    "Optional absolute directory/file path for file manager launches",
                ),
                p(
                    "url",
                    ParamType::Str,
                    false,
                    "Optional HTTP(S) URL for browser handoff launches",
                ),
            ],
        },
        ActionDesc {
            name: String::from("set_timezone"),
            description: String::from(
                "Update persisted system timezone and UTC offset in /etc/settings.cfg and /etc/timezone",
            ),
            required_action: ActionMask::ADMIN,
            params: vec![
                p("timezone", ParamType::Str, true, "IANA timezone name"),
                p(
                    "tz_offset_min",
                    ParamType::Str,
                    true,
                    "Signed UTC offset in minutes (-720..=840)",
                ),
            ],
        },
        ActionDesc {
            name: String::from("eject_usb"),
            description: String::from("Request supervisor to flush and safely unmount /mnt/usb"),
            required_action: ActionMask::ADMIN,
            params: Vec::new(),
        },
        ActionDesc {
            name: String::from("set_usb_status"),
            description: String::from("Admin: update live /mnt/usb mounted status"),
            required_action: ActionMask::ADMIN,
            params: vec![p(
                "mounted",
                ParamType::Bool,
                true,
                "Whether /mnt/usb is currently mounted",
            )],
        },
    ];
    crate::sys_diag_ops::register_sys_diag_actions(&mut actions);
    crate::power_ops::register_power_actions(&mut actions);
    crate::tpm_ops::register_tpm_actions(&mut actions);
    crate::engine::diag_ops::register_diag_actions(&mut actions);
    crate::engine::driver_domain_ops::register_driver_domain_actions(&mut actions);
    crate::edition::register_edition_actions(&mut actions);
    actions.extend(crate::supervision_ops::sys_supervision_actions());
    actions.extend(crate::resource_policy_ops::sys_resource_policy_actions());
    actions.extend(crate::identity_ops::sys_identity_actions());
    actions.extend(crate::migration_ops::sys_migration_actions());
    actions.extend(crate::portability_ops::sys_portability_actions());
    actions.extend(crate::composable_ops::sys_composable_actions());
    actions.extend(crate::local_intel_ops::sys_local_intel_actions());
    actions.extend(crate::runtime_twin_ops::sys_runtime_twin_actions());
    actions.extend(crate::studio_ops::sys_studio_actions());
    registry.register(ServiceDesc {
        name: String::from("sys"),
        version: String::from("0.1.0"),
        description: String::from(
            "System hardware probe inventory, graphical OS installer coordination, and power control",
        ),
        actions,
    });
}

impl<F: BrokerFs> BrokerEngine<F> {
    fn install_plan_has_valid_password(plan: &str) -> bool {
        let mut pass = "";
        for line in plan.lines() {
            if let Some(val) = line.strip_prefix("vault_pass=") {
                pass = val;
            }
        }
        !pass.trim().is_empty()
    }

    pub(crate) fn exec_sys_install_start(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let plan = require_str_arg(req, "plan")?;
        if plan.is_empty() || plan.len() > 4096 || plan.contains('\0') || !plan.contains('=') {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_install_plan",
            ));
        }
        if !Self::install_plan_has_valid_password(plan) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "empty_password_denied",
            ));
        }
        if matches!(self.sys.install_state.as_str(), "running" | "done") {
            return Err(ExecFailure::with_detail(
                RBusError::Conflict,
                "install_already_running_or_done",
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
        let session_event = self.sys.pending_session_event.take();
        let open_path = self.sys.pending_open.take().map(|open| open.path);
        let launch_app = self.sys.pending_launch_app.take();
        let eject_usb = core::mem::replace(&mut self.sys.pending_usb_eject, false);
        let kill_pid = self.sys.pending_kill_pid.take().unwrap_or(0);
        let restart_driver = self.sys.pending_restart_driver.take();
        let power_mode = self.power.take_pending_power_mode();
        let backlight_pct = self.power.take_pending_backlight_pct().unwrap_or(0);
        let pty_spawn = self.pty.take_pending_spawn();
        let (pty_id, pty_elf, pty_args, pty_cols, pty_rows) = match pty_spawn {
            Some(sp) => (
                sp.pty_id,
                sp.elf_path,
                sp.args,
                u64::from(sp.cols),
                u64::from(sp.rows),
            ),
            None => (0, String::new(), String::new(), 80, 24),
        };
        let payload = Value::Map(vec![
            (String::from("has_install"), Value::Bool(plan.is_some())),
            (String::from("plan"), Value::Str(plan.unwrap_or_default())),
            (
                String::from("power_action"),
                Value::Str(power.unwrap_or_default()),
            ),
            (
                String::from("session_event"),
                Value::Str(session_event.unwrap_or_default()),
            ),
            (
                String::from("open_path"),
                Value::Str(open_path.unwrap_or_default()),
            ),
            (
                String::from("launch_app"),
                Value::Str(launch_app.unwrap_or_default()),
            ),
            (String::from("eject_usb"), Value::Bool(eject_usb)),
            (String::from("kill_pid"), Value::U64(kill_pid)),
            (
                String::from("restart_driver"),
                Value::Str(restart_driver.unwrap_or_default()),
            ),
            (
                String::from("power_mode"),
                Value::Str(power_mode.unwrap_or_default()),
            ),
            (String::from("backlight_pct"), Value::U64(backlight_pct)),
            (String::from("pty_spawn_id"), Value::U64(pty_id)),
            (String::from("pty_spawn_elf"), Value::Str(pty_elf)),
            (String::from("pty_spawn_args"), Value::Str(pty_args)),
            (String::from("pty_spawn_cols"), Value::U64(pty_cols)),
            (String::from("pty_spawn_rows"), Value::U64(pty_rows)),
        ]);
        Ok((None, payload, String::from("service:sys")))
    }

    pub(crate) fn exec_sys_launch_app(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let app = require_str_arg(req, "app")?.trim();
        if !matches!(
            app,
            "terminal"
                | "browser"
                | "firefox"
                | "browser-fallback"
                | "files"
                | "editor"
                | "guard"
                | "ai"
                | "store"
                | "sysmon"
                | "settings"
                | "hwdiag"
                | "inspector"
                | "install-gui"
                | "demo3d"
        ) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_launch_app",
            ));
        }
        let queued = if app == "files"
            && let Some(raw_path) = req
                .args
                .iter()
                .find(|(k, _)| k == "path")
                .and_then(|(_, v)| v.as_str())
        {
            let trimmed = raw_path.trim();
            if trimmed.starts_with('/')
                && trimmed.len() <= 256
                && !trimmed.chars().any(|c| c.is_control())
            {
                format!("files:{trimmed}")
            } else {
                String::from(app)
            }
        } else if matches!(app, "firefox" | "browser")
            && let Some(raw_url) = req
                .args
                .iter()
                .find(|(k, _)| k == "url")
                .and_then(|(_, v)| v.as_str())
        {
            let trimmed = raw_url.trim();
            if (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
                && trimmed.len() <= 512
                && !trimmed
                    .chars()
                    .any(|c| c.is_control() || c.is_ascii_whitespace())
            {
                format!("{app}:{trimmed}")
            } else {
                String::from(app)
            }
        } else {
            String::from(app)
        };
        self.sys.pending_launch_app = Some(queued.clone());
        let payload = Value::Map(vec![
            (String::from("queued"), Value::Bool(true)),
            (String::from("app"), Value::Str(queued)),
        ]);
        Ok((None, payload, String::from("service:sys")))
    }

    pub(crate) fn exec_sys_set_timezone(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let tz = require_str_arg(req, "timezone")?.trim();
        if tz.is_empty()
            || tz.len() > 48
            || !tz
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '+'))
        {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_timezone",
            ));
        }
        let off_raw = require_str_arg(req, "tz_offset_min")?.trim();
        let Ok(offset) = off_raw.parse::<i64>() else {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_tz_offset",
            ));
        };
        let clamped = offset.clamp(-720, 840);
        let _ = self.fs.mkdir("/etc");
        let mut merged = String::new();
        let mut saw_tz = false;
        let mut saw_off = false;
        if let Ok(existing) = self.fs.read_file("/etc/settings.cfg")
            && let Ok(text) = core::str::from_utf8(&existing)
        {
            for line in text.lines() {
                if line.starts_with("timezone=") {
                    merged.push_str(&format!("timezone={tz}\n"));
                    saw_tz = true;
                } else if line.starts_with("tz_offset_min=") {
                    merged.push_str(&format!("tz_offset_min={clamped}\n"));
                    saw_off = true;
                } else if !line.trim().is_empty() {
                    merged.push_str(line);
                    merged.push('\n');
                }
            }
        }
        if !saw_tz {
            merged.push_str(&format!("timezone={tz}\n"));
        }
        if !saw_off {
            merged.push_str(&format!("tz_offset_min={clamped}\n"));
        }
        let _ = self
            .fs
            .write_file("/etc/settings.cfg", merged.as_bytes(), false);
        let _ = self
            .fs
            .write_file("/etc/timezone", format!("{tz}\n").as_bytes(), false);
        let payload = Value::Map(vec![
            (String::from("timezone"), Value::Str(String::from(tz))),
            (
                String::from("tz_offset_min"),
                Value::Str(format!("{clamped}")),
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
        if message.len() > 512 {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "progress_message_too_large",
            ));
        }
        self.sys.install_state = String::from(state);
        self.sys.install_percent = percent;
        self.sys.install_message = String::from(message);
        let payload = Value::Map(vec![(String::from("ok"), Value::Bool(true))]);
        Ok((None, payload, String::from("service:sys")))
    }

    pub(crate) fn exec_sys_eject_usb(&mut self) -> Result<ExecSuccess, ExecFailure> {
        self.sys.pending_usb_eject = true;
        let payload = Value::Map(vec![
            (String::from("accepted"), Value::Bool(true)),
            (
                String::from("usb_mounted"),
                Value::Bool(self.sys.usb_mounted),
            ),
        ]);
        Ok((None, payload, String::from("service:sys")))
    }

    pub(crate) fn exec_sys_set_usb_status(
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
        let mounted = req
            .arg("mounted")
            .and_then(Value::as_bool)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "missing_mounted"))?;
        self.sys.usb_mounted = mounted;
        let payload = Value::Map(vec![
            (String::from("ok"), Value::Bool(true)),
            (String::from("usb_mounted"), Value::Bool(mounted)),
        ]);
        Ok((None, payload, String::from("service:sys")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{BOOT_GEN, BrokerEngine, CallerContext};
    use alloc::collections::BTreeMap;
    use rustic_rbus::{
        AutonomyMode, ConfirmationPolicy, GrantIssuePayload, ResourceScope, SubjectId,
    };
    use rustic_sdk::vfs::{DiffEntry, DirEntry, FileKind, SnapshotInfo, Stat, VfsError};

    #[derive(Default)]
    struct TinyFs {
        files: BTreeMap<String, Vec<u8>>,
    }

    impl BrokerFs for TinyFs {
        fn read_file(&mut self, path: &str) -> Result<Vec<u8>, VfsError> {
            self.files.get(path).cloned().ok_or(VfsError::NotFound)
        }
        fn write_file(&mut self, path: &str, data: &[u8], append: bool) -> Result<(), VfsError> {
            if append {
                self.files
                    .entry(String::from(path))
                    .or_default()
                    .extend_from_slice(data);
            } else {
                self.files.insert(String::from(path), data.to_vec());
            }
            Ok(())
        }
        fn mkdir(&mut self, _path: &str) -> Result<u64, VfsError> {
            Ok(1)
        }
        fn unlink(&mut self, path: &str) -> Result<(), VfsError> {
            self.files.remove(path);
            Ok(())
        }
        fn readdir(&mut self, _path: &str) -> Result<Vec<DirEntry>, VfsError> {
            Ok(Vec::new())
        }
        fn stat(&mut self, path: &str) -> Result<Stat, VfsError> {
            let len = self.files.get(path).ok_or(VfsError::NotFound)?.len() as u64;
            Ok(Stat {
                ino: 1,
                kind: FileKind::File,
                size: len,
                blocks: 1,
                mode: 0o644,
                links: 1,
                generation: 1,
                created_tick: 0,
                modified_tick: 0,
            })
        }
        fn snap_create(&mut self, _path: &str, _name: &str) -> Result<(u64, u64), VfsError> {
            Ok((1, 1))
        }
        fn snap_list(&mut self, _path: &str) -> Result<Vec<SnapshotInfo>, VfsError> {
            Ok(Vec::new())
        }
        fn snap_diff(
            &mut self,
            _path: &str,
            _from: Option<&str>,
            _to: Option<&str>,
        ) -> Result<Vec<DiffEntry>, VfsError> {
            Ok(Vec::new())
        }
        fn snap_rollback(&mut self, _path: &str, _name: &str) -> Result<(), VfsError> {
            Ok(())
        }
        fn snap_delete(&mut self, _path: &str, _name: &str) -> Result<(), VfsError> {
            Ok(())
        }
        fn vault_unlock(&mut self, _passphrase: &str) -> Result<(bool, u64), VfsError> {
            Ok((true, 96))
        }
        fn vault_lock(&mut self) -> Result<u64, VfsError> {
            Ok(96)
        }
        fn vault_status(&mut self) -> Result<(bool, bool, u64), VfsError> {
            Ok((false, false, 0))
        }
    }

    const ADMIN: CallerContext = CallerContext {
        subject: SubjectId::new(1, BOOT_GEN),
        is_admin: true,
    };
    const WIZARD: CallerContext = CallerContext {
        subject: SubjectId::new(22, BOOT_GEN),
        is_admin: false,
    };
    const UNTRUSTED: CallerContext = CallerContext {
        subject: SubjectId::new(99, BOOT_GEN),
        is_admin: false,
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
    fn sys_state_defaults_cleanly() {
        let state = SysState::new();
        assert_eq!(state.install_state, "idle");
        assert_eq!(state.install_percent, 0);
        assert!(state.pending_install_plan.is_none());
        assert!(state.pending_power.is_none());
    }

    #[test]
    fn sys_enforces_admin_boundaries_conflict_states_and_never_logs_vault_passphrase() {
        let mut engine = BrokerEngine::new(TinyFs::default());
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: WIZARD.subject,
                    scope: ResourceScope::Service(String::from("sys")),
                    actions: ActionMask::READ | ActionMask::ADMIN,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: None,
                    snapshot_name: None,
                },
                1,
            )
            .unwrap();

        // Untrusted caller with zero grants is denied.
        assert_eq!(
            engine
                .handle_call(UNTRUSTED, &sys_req("hw_info", Vec::new()), 2)
                .status,
            Err(RBusError::Denied)
        );
        // Non-admin wizard with ADMIN grant still cannot invoke broker-admin-only endpoints.
        assert_eq!(
            engine
                .handle_call(
                    WIZARD,
                    &sys_req(
                        "set_hw",
                        vec![(String::from("summary"), Value::Str(String::from("x")))]
                    ),
                    3
                )
                .status,
            Err(RBusError::Denied)
        );
        assert_eq!(
            engine
                .handle_call(WIZARD, &sys_req("poll_control", Vec::new()), 4)
                .status,
            Err(RBusError::Denied)
        );
        assert_eq!(
            engine
                .handle_call(
                    WIZARD,
                    &sys_req(
                        "set_progress",
                        vec![
                            (String::from("state"), Value::Str(String::from("done"))),
                            (String::from("percent"), Value::U64(100)),
                            (String::from("message"), Value::Str(String::from("spoof"))),
                        ]
                    ),
                    5
                )
                .status,
            Err(RBusError::Denied)
        );

        // Invalid plans (empty, missing '=', NUL byte) and invalid power actions rejected.
        for bad_plan in [
            "",
            "no_equals_here",
            "disk_driver=ahci\0bad",
            "disk_driver=nvme\n",
            "disk_driver=nvme\nvault_pass=\n",
            "disk_driver=nvme\nvault_pass=   \t \n",
        ] {
            assert_eq!(
                engine
                    .handle_call(
                        WIZARD,
                        &sys_req(
                            "install_start",
                            vec![(String::from("plan"), Value::Str(String::from(bad_plan)))]
                        ),
                        6
                    )
                    .status,
                Err(RBusError::Invalid)
            );
        }
        assert_eq!(
            engine
                .handle_call(
                    WIZARD,
                    &sys_req(
                        "power",
                        vec![(String::from("action"), Value::Str(String::from("halt")))]
                    ),
                    7
                )
                .status,
            Err(RBusError::Invalid)
        );

        // Valid install_start queues plan; duplicate while running returns Conflict.
        let secret_plan = "disk_driver=nvme\nvault_pass=UltraSecretQaPass!\n";
        assert_eq!(
            engine
                .handle_call(
                    WIZARD,
                    &sys_req(
                        "install_start",
                        vec![(String::from("plan"), Value::Str(String::from(secret_plan)))]
                    ),
                    8
                )
                .status,
            Ok(())
        );
        assert_eq!(
            engine
                .handle_call(
                    WIZARD,
                    &sys_req(
                        "install_start",
                        vec![(String::from("plan"), Value::Str(String::from(secret_plan)))]
                    ),
                    9
                )
                .status,
            Err(RBusError::Conflict)
        );

        // Failed install allows retry; completed install rejects re-install with Conflict.
        assert_eq!(
            engine
                .handle_call(
                    ADMIN,
                    &sys_req(
                        "set_progress",
                        vec![
                            (String::from("state"), Value::Str(String::from("failed"))),
                            (String::from("percent"), Value::U64(0)),
                            (
                                String::from("message"),
                                Value::Str(String::from("disk error"))
                            ),
                        ]
                    ),
                    10
                )
                .status,
            Ok(())
        );
        assert_eq!(
            engine
                .handle_call(
                    WIZARD,
                    &sys_req(
                        "install_start",
                        vec![(String::from("plan"), Value::Str(String::from(secret_plan)))]
                    ),
                    11
                )
                .status,
            Ok(())
        );
        assert_eq!(
            engine
                .handle_call(
                    ADMIN,
                    &sys_req(
                        "set_progress",
                        vec![
                            (String::from("state"), Value::Str(String::from("done"))),
                            (String::from("percent"), Value::U64(100)),
                            (String::from("message"), Value::Str(String::from("Done"))),
                        ]
                    ),
                    12
                )
                .status,
            Ok(())
        );
        assert_eq!(
            engine
                .handle_call(
                    WIZARD,
                    &sys_req(
                        "install_start",
                        vec![(String::from("plan"), Value::Str(String::from(secret_plan)))]
                    ),
                    13
                )
                .status,
            Err(RBusError::Conflict)
        );

        // Security audit: `/var/audit.log` must NEVER contain the vault passphrase!
        if let Some(audit_bytes) = engine.fs().files.get("/var/audit.log") {
            let text = core::str::from_utf8(audit_bytes).unwrap();
            assert!(!text.contains("UltraSecretQaPass!"));
        }

        // Empty idle `sys.poll_control` and `sys.install_status` must not append to `/var/audit.log`.
        let before_len = engine.fs().files.get("/var/audit.log").map_or(0, Vec::len);
        // Drain pending plan from the earlier install_start first.
        let _ = engine.handle_call(ADMIN, &sys_req("poll_control", Vec::new()), 14);
        let after_drain_len = engine.fs().files.get("/var/audit.log").map_or(0, Vec::len);
        assert!(after_drain_len > before_len);
        let idle_poll = engine.handle_call(ADMIN, &sys_req("poll_control", Vec::new()), 15);
        assert_eq!(idle_poll.status, Ok(()));
        assert_eq!(idle_poll.audit_seq, 0);
        let idle_status = engine.handle_call(WIZARD, &sys_req("install_status", Vec::new()), 16);
        assert_eq!(idle_status.status, Ok(()));
        assert_eq!(idle_status.audit_seq, 0);
        let after_idle_len = engine.fs().files.get("/var/audit.log").map_or(0, Vec::len);
        assert_eq!(after_idle_len, after_drain_len);

        // M27: USB mounted status + safe eject request control round-trip.
        assert_eq!(
            engine
                .handle_call(
                    WIZARD,
                    &sys_req(
                        "set_usb_status",
                        vec![(String::from("mounted"), Value::Bool(true))]
                    ),
                    17
                )
                .status,
            Err(RBusError::Denied)
        );
        assert_eq!(
            engine
                .handle_call(
                    ADMIN,
                    &sys_req(
                        "set_usb_status",
                        vec![(String::from("mounted"), Value::Bool(true))]
                    ),
                    18
                )
                .status,
            Ok(())
        );
        let ej = engine.handle_call(WIZARD, &sys_req("eject_usb", Vec::new()), 19);
        assert_eq!(ej.status, Ok(()));
        assert_eq!(
            ej.payload.get("usb_mounted").and_then(Value::as_bool),
            Some(true)
        );
        let ctrl = engine.handle_call(ADMIN, &sys_req("poll_control", Vec::new()), 20);
        assert_eq!(ctrl.status, Ok(()));
        assert_eq!(
            ctrl.payload.get("eject_usb").and_then(Value::as_bool),
            Some(true)
        );
        assert!(ctrl.audit_seq > 0);
        // Subsequent idle poll clears eject_usb and stays silent in audit log.
        let ctrl2 = engine.handle_call(ADMIN, &sys_req("poll_control", Vec::new()), 21);
        assert_eq!(
            ctrl2.payload.get("eject_usb").and_then(Value::as_bool),
            Some(false)
        );
        assert_eq!(ctrl2.audit_seq, 0);
    }
}
