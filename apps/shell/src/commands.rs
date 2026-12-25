// SPDX-License-Identifier: Apache-2.0
//! Shell command execution, pipelines, redirections, builtins, filters, and host tests.

use alloc::{format, string::String, vec::Vec};
use core::fmt::Write;
use rustic_sdk::abi::{runtime, supervisor};

use crate::{
    fs_cmds::{self, ExecVmoBundle, ShellVfs, resolve_path},
    jobs::{self, JobTable},
    m4_cmds, m5_cmds, m19_cmds, m21_cmds, m22_cmds,
    parser::{self, CommandLine, OutputRedirect, Stage},
    rbus_cmds::{self, ShellRBus},
};

/// Failure returned by a supervisor IPC query or control request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientError;

/// Outcome of a `supervisor::EXEC_VMO` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecOutcome {
    pub pid: u64,
    pub exit_kind: u64,
    pub exit_code: u64,
}

/// Live or exited status returned by `supervisor::POLL_CHILD`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildStatus {
    Running,
    Exited { exit_kind: u64, exit_code: u64 },
}

/// Provisioned Ring-3 service endpoints and PIDs returned by `supervisor::GET_SERVICES`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct ServiceInfo {
    pub rbus_ep: u64,
    pub mcp_pid: u64,
    pub rbus_pid: u64,
    pub vsock_pid: u64,
    pub net_srv_pid: u64,
    pub compositor_pid: u64,
}

/// Supervisor IPC operations needed by shell commands.
pub trait SupervisorClient {
    fn info(&mut self) -> Result<[u64; 8], ClientError>;
    fn process(&mut self, slot: u64) -> Result<[u64; 8], ClientError>;
    fn request_exit(&mut self) -> Result<(), ClientError>;
    fn request_power_off(&mut self) -> Result<(), ClientError> {
        self.request_exit()
    }
    fn request_reboot(&mut self) -> Result<(), ClientError> {
        self.request_exit()
    }
    fn install_os(&mut self) -> Result<[u64; 8], ClientError> {
        Err(ClientError)
    }
    fn exec_vmo(&mut self, bundle: ExecVmoBundle, flags: u64) -> Result<ExecOutcome, ClientError>;
    fn spawn_rbus(&mut self, bundle: ExecVmoBundle) -> Result<u64, ClientError>;
    fn start_wait(&mut self, pid: u64, flags: u64) -> Result<ExecOutcome, ClientError>;
    fn kill_child(&mut self, pid: u64) -> Result<(), ClientError>;
    fn poll_child(&mut self, pid: u64) -> Result<ChildStatus, ClientError>;
    fn wait_child(&mut self, pid: u64) -> Result<(u64, u64), ClientError>;
    fn services(&mut self) -> Result<ServiceInfo, ClientError>;
    fn monotonic_ns(&self) -> u64 {
        0
    }
    fn wall_ns(&self) -> u64 {
        0
    }
}

/// Mutable shell session state (working directory and background job table).
pub struct ShellState {
    pub cwd: String,
    pub jobs: JobTable,
}

impl Default for ShellState {
    fn default() -> Self {
        Self::new()
    }
}

impl ShellState {
    pub fn new() -> Self {
        Self {
            cwd: String::from("/"),
            jobs: JobTable::new(),
        }
    }
}

/// Result of executing one shell input line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineResult {
    pub output: Vec<u8>,
    pub should_exit: bool,
}

/// Parses and executes one raw input line.
pub fn execute_line(
    line: &str,
    state: &mut ShellState,
    history: &[&str],
    sup: &mut impl SupervisorClient,
    vfs: &mut impl ShellVfs,
    rbus: &mut impl ShellRBus,
) -> LineResult {
    match parser::parse(line) {
        Ok(None) => LineResult {
            output: Vec::new(),
            should_exit: false,
        },
        Ok(Some(cmd_line)) => execute_command_line(&cmd_line, state, history, sup, vfs, rbus),
        Err(err) => LineResult {
            output: format!("parse error: {err}\n").into_bytes(),
            should_exit: false,
        },
    }
}

/// Executes a parsed [`CommandLine`] with full pipeline and redirection support.
pub fn execute_command_line(
    cmd_line: &CommandLine,
    state: &mut ShellState,
    history: &[&str],
    sup: &mut impl SupervisorClient,
    vfs: &mut impl ShellVfs,
    rbus: &mut impl ShellRBus,
) -> LineResult {
    if cmd_line.background {
        let single = cmd_line.stages.len() == 1
            && cmd_line.stages[0].stdin_file.is_none()
            && cmd_line.stages[0].stdout_file.is_none()
            && cmd_line.stages[0].argv.first().map(String::as_str) == Some("exec");
        if !single {
            return LineResult {
                output: b"error: background '&' is only supported with 'exec'\n".to_vec(),
                should_exit: false,
            };
        }
        let mut out = Vec::new();
        if let Err(err) = jobs::cmd_exec(
            &state.cwd,
            &cmd_line.stages[0].argv[1..],
            true,
            &mut state.jobs,
            sup,
            vfs,
            &mut out,
        ) {
            out = format!("{err}\n").into_bytes();
        }
        return LineResult {
            output: out,
            should_exit: false,
        };
    }

    let stage_count = cmd_line.stages.len();
    let mut pipe_buf = Vec::new();

    if let Some(ref raw_in) = cmd_line.stages[0].stdin_file {
        if !vfs.available() {
            return LineResult {
                output: b"error: filesystem unavailable\n".to_vec(),
                should_exit: false,
            };
        }
        let path = match resolve_path(&state.cwd, raw_in) {
            Ok(p) => p,
            Err(e) => {
                return LineResult {
                    output: format!("redirect <: {raw_in}: {e}\n").into_bytes(),
                    should_exit: false,
                };
            }
        };
        match vfs.read_to_vec(&path) {
            Ok(bytes) => pipe_buf = bytes,
            Err(e) => {
                return LineResult {
                    output: format!("redirect <: {path}: {e}\n").into_bytes(),
                    should_exit: false,
                };
            }
        }
    }

    let mut should_exit = false;
    for (idx, stage) in cmd_line.stages.iter().enumerate() {
        let mut stage_out = Vec::new();
        let is_single = stage_count == 1;
        match execute_stage(
            stage,
            &pipe_buf,
            is_single,
            state,
            history,
            sup,
            vfs,
            rbus,
            &mut stage_out,
        ) {
            Ok(exit_now) => {
                if exit_now {
                    should_exit = true;
                }
                pipe_buf = stage_out;
            }
            Err(err) => {
                return LineResult {
                    output: format!("{err}\n").into_bytes(),
                    should_exit: false,
                };
            }
        }

        if idx + 1 == stage_count
            && let Some(ref redir) = stage.stdout_file
        {
            if !vfs.available() {
                return LineResult {
                    output: b"error: filesystem unavailable\n".to_vec(),
                    should_exit: false,
                };
            }
            let (raw_out, append) = match redir {
                OutputRedirect::Truncate(p) => (p.as_str(), false),
                OutputRedirect::Append(p) => (p.as_str(), true),
            };
            let path = match resolve_path(&state.cwd, raw_out) {
                Ok(p) => p,
                Err(e) => {
                    return LineResult {
                        output: format!("redirect >: {raw_out}: {e}\n").into_bytes(),
                        should_exit: false,
                    };
                }
            };
            if let Err(e) = vfs.write_all(&path, &pipe_buf, append) {
                return LineResult {
                    output: format!("redirect >: {path}: {e}\n").into_bytes(),
                    should_exit: false,
                };
            }
            pipe_buf.clear();
        }
    }

    LineResult {
        output: pipe_buf,
        should_exit,
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_stage(
    stage: &Stage,
    stdin: &[u8],
    is_single: bool,
    state: &mut ShellState,
    history: &[&str],
    sup: &mut impl SupervisorClient,
    vfs: &mut impl ShellVfs,
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<bool, String> {
    let cmd = stage.argv[0].as_str();
    let args = &stage.argv[1..];

    match cmd {
        "help" => {
            if !args.is_empty() {
                return Err(String::from("usage: help"));
            }
            write_help(out);
            Ok(false)
        }
        "echo" => {
            for (idx, arg) in args.iter().enumerate() {
                if idx > 0 {
                    out.push(b' ');
                }
                out.extend_from_slice(arg.as_bytes());
            }
            out.push(b'\n');
            Ok(false)
        }
        "uptime" => {
            if !args.is_empty() {
                return Err(String::from("usage: uptime"));
            }
            let info = sup
                .info()
                .map_err(|_| String::from("error: supervisor info unavailable"))?;
            let mono_ns = sup.monotonic_ns();
            let line = if mono_ns > 0 {
                let mono_ms = mono_ns / rustic_sdk::time::NANOS_PER_MILLI;
                format!("uptime: {} ticks ({mono_ms} ms)\n", info[1])
            } else {
                format!("uptime: {} ticks\n", info[1])
            };
            out.extend_from_slice(line.as_bytes());
            Ok(false)
        }
        "date" => {
            if !args.is_empty() {
                return Err(String::from("usage: date"));
            }
            let wall_ns = sup.wall_ns();
            let line = if wall_ns == 0 {
                String::from("date: unavailable (no RTC)\n")
            } else {
                let secs = wall_ns / rustic_sdk::time::NANOS_PER_SEC;
                let utc = rustic_sdk::time::format_utc_iso8601(secs);
                let mut tz_name: Option<String> = None;
                let mut tz_offset_min: i64 = 0;
                if vfs.available()
                    && let Ok(raw) = vfs.read_to_vec("/etc/settings.cfg")
                    && let Ok(text) = core::str::from_utf8(&raw)
                {
                    for cfg_line in text.lines().map(str::trim) {
                        if let Some(v) = cfg_line.strip_prefix("timezone=")
                            && !v.is_empty()
                        {
                            tz_name = Some(String::from(v));
                        } else if let Some(v) = cfg_line.strip_prefix("tz_offset_min=")
                            && let Ok(mins) = v.parse::<i64>()
                        {
                            tz_offset_min = mins.clamp(-720, 840);
                        }
                    }
                }
                if let Some(tz) = tz_name {
                    let local_secs = if tz_offset_min >= 0 {
                        secs.saturating_add((tz_offset_min as u64) * 60)
                    } else {
                        secs.saturating_sub((tz_offset_min.unsigned_abs()) * 60)
                    };
                    let local = rustic_sdk::time::format_utc_iso8601(local_secs);
                    let local_no_z = local.strip_suffix('Z').unwrap_or(&local);
                    format!("{local_no_z} {tz} (UTC {utc}, epoch={secs})\n")
                } else {
                    format!("{utc} (epoch={secs})\n")
                }
            };
            out.extend_from_slice(line.as_bytes());
            Ok(false)
        }
        "hostname" => {
            if !args.is_empty() {
                return Err(String::from("usage: hostname"));
            }
            let name = if vfs.available()
                && let Ok(raw) = vfs.read_to_vec("/etc/hostname")
                && let Ok(text) = core::str::from_utf8(&raw)
                && let Some(first) = text.lines().map(str::trim).find(|l| !l.is_empty())
            {
                String::from(first)
            } else {
                String::from("rustic-os")
            };
            out.extend_from_slice(format!("{name}\n").as_bytes());
            Ok(false)
        }
        "mem" => {
            if !args.is_empty() {
                return Err(String::from("usage: mem"));
            }
            let info = sup
                .info()
                .map_err(|_| String::from("error: supervisor info unavailable"))?;
            let line = format!(
                "free_frames={} heap_pages={} ipc_channels={}\n",
                info[2], info[6], info[5]
            );
            out.extend_from_slice(line.as_bytes());
            Ok(false)
        }
        "ps" => {
            if !args.is_empty() {
                return Err(String::from("usage: ps"));
            }
            cmd_ps(sup, out)?;
            Ok(false)
        }
        "exit" => {
            if !args.is_empty() {
                return Err(String::from("usage: exit"));
            }
            if !is_single {
                return Err(String::from("exit: cannot run inside a pipeline"));
            }
            sup.request_exit()
                .map_err(|_| String::from("error: shutdown refused"))?;
            out.extend_from_slice(b"shutting down...\n");
            Ok(true)
        }
        "poweroff" => {
            if !args.is_empty() {
                return Err(String::from("usage: poweroff"));
            }
            if !is_single {
                return Err(String::from("poweroff: cannot run inside a pipeline"));
            }
            sup.request_power_off()
                .map_err(|_| String::from("error: poweroff refused"))?;
            out.extend_from_slice(b"powering off (ACPI S5)...\n");
            Ok(true)
        }
        "reboot" => {
            if !args.is_empty() {
                return Err(String::from("usage: reboot"));
            }
            if !is_single {
                return Err(String::from("reboot: cannot run inside a pipeline"));
            }
            sup.request_reboot()
                .map_err(|_| String::from("error: reboot refused"))?;
            out.extend_from_slice(b"rebooting (ACPI reset)...\n");
            Ok(true)
        }
        "install-os" => {
            if !args.is_empty() {
                return Err(String::from("usage: install-os"));
            }
            if !is_single {
                return Err(String::from("install-os: cannot run inside a pipeline"));
            }
            let reply = sup
                .install_os()
                .map_err(|_| String::from("error: install-os failed (no unmounted target disk or /bin/installer.elf missing)"))?;
            let exit_kind = reply[1];
            let exit_code = reply[2];
            let driver = program_name(reply[3]);
            let sectors = reply[4];
            let mib = (sectors * 512) / (1024 * 1024);
            let line = format!(
                "install-os: driver={driver} sectors={sectors} ({mib} MiB) exit_kind={exit_kind} exit_code={exit_code}\n"
            );
            out.extend_from_slice(line.as_bytes());
            Ok(false)
        }
        "history" => {
            if !args.is_empty() {
                return Err(String::from("usage: history"));
            }
            let mut text = String::new();
            for (idx, entry) in history.iter().enumerate() {
                let _ = writeln!(text, "{:>4}  {entry}", idx + 1);
            }
            out.extend_from_slice(text.as_bytes());
            Ok(false)
        }
        "grep" => {
            cmd_grep(&state.cwd, args, stdin, vfs, out)?;
            Ok(false)
        }
        "wc" => {
            cmd_wc(&state.cwd, args, stdin, vfs, out)?;
            Ok(false)
        }
        "head" => {
            cmd_head(&state.cwd, args, stdin, vfs, out)?;
            Ok(false)
        }
        "sort" => {
            cmd_sort(&state.cwd, args, stdin, vfs, out)?;
            Ok(false)
        }
        "pwd" => {
            fs_cmds::cmd_pwd(&state.cwd, args, out)?;
            Ok(false)
        }
        "cd" => {
            fs_cmds::cmd_cd(&mut state.cwd, args, vfs, is_single)?;
            Ok(false)
        }
        "ls" => {
            fs_cmds::cmd_ls(&state.cwd, args, vfs, out)?;
            Ok(false)
        }
        "cat" => {
            fs_cmds::cmd_cat(&state.cwd, args, stdin, vfs, out)?;
            Ok(false)
        }
        "mkdir" => {
            fs_cmds::cmd_mkdir(&state.cwd, args, vfs)?;
            Ok(false)
        }
        "rm" => {
            fs_cmds::cmd_rm(&state.cwd, args, vfs)?;
            Ok(false)
        }
        "rmdir" => {
            fs_cmds::cmd_rmdir(&state.cwd, args, vfs)?;
            Ok(false)
        }
        "mv" => {
            fs_cmds::cmd_mv(&state.cwd, args, vfs)?;
            Ok(false)
        }
        "stat" => {
            fs_cmds::cmd_stat(&state.cwd, args, vfs, out)?;
            Ok(false)
        }
        "df" => {
            fs_cmds::cmd_df(&state.cwd, args, vfs, out)?;
            Ok(false)
        }
        "sync" => {
            fs_cmds::cmd_sync(&state.cwd, args, vfs, out)?;
            Ok(false)
        }
        "snap" => {
            fs_cmds::cmd_snap(args, vfs, out)?;
            Ok(false)
        }
        "exec" => {
            if !is_single || stage.stdin_file.is_some() || stage.stdout_file.is_some() {
                return Err(String::from(
                    "exec: pipelines and redirections are not supported",
                ));
            }
            jobs::cmd_exec(&state.cwd, args, false, &mut state.jobs, sup, vfs, out)?;
            Ok(false)
        }
        "edit" => {
            if !is_single || stage.stdin_file.is_some() || stage.stdout_file.is_some() {
                return Err(String::from(
                    "edit: requires interactive foreground console",
                ));
            }
            jobs::cmd_edit(&state.cwd, args, sup, vfs, out)?;
            Ok(false)
        }
        "jobs" => {
            jobs::cmd_jobs(args, &mut state.jobs, sup, out)?;
            Ok(false)
        }
        "kill" => {
            jobs::cmd_kill(args, &mut state.jobs, sup, out)?;
            Ok(false)
        }
        "wait" => {
            jobs::cmd_wait(args, &mut state.jobs, sup, rbus, out)?;
            Ok(false)
        }
        "rbus" => {
            rbus_cmds::cmd_rbus(&state.cwd, args, rbus, out)?;
            Ok(false)
        }
        "grant" => {
            rbus_cmds::cmd_grant(&state.cwd, args, rbus, out)?;
            Ok(false)
        }
        "grants" => {
            rbus_cmds::cmd_grants(args, rbus, out)?;
            Ok(false)
        }
        "revoke" => {
            rbus_cmds::cmd_revoke(args, rbus, out)?;
            Ok(false)
        }
        "audit" => {
            rbus_cmds::cmd_audit(args, rbus, out)?;
            Ok(false)
        }
        "approvals" => {
            rbus_cmds::cmd_approvals(args, rbus, out)?;
            Ok(false)
        }
        "approve" => {
            rbus_cmds::cmd_approval_decide(true, args, rbus, out)?;
            Ok(false)
        }
        "deny" => {
            rbus_cmds::cmd_approval_decide(false, args, rbus, out)?;
            Ok(false)
        }
        "net" => {
            m4_cmds::cmd_net(args, rbus, out)?;
            Ok(false)
        }
        "pkg" => {
            m4_cmds::cmd_pkg(&state.cwd, args, rbus, out)?;
            Ok(false)
        }
        "agent" => {
            if !is_single || stage.stdin_file.is_some() || stage.stdout_file.is_some() {
                return Err(String::from(
                    "agent: pipelines and redirections are not supported",
                ));
            }
            m4_cmds::cmd_agent(&state.cwd, false, args, sup, vfs, rbus, out)?;
            Ok(false)
        }
        "agent-run" => {
            if !is_single || stage.stdin_file.is_some() || stage.stdout_file.is_some() {
                return Err(String::from(
                    "agent-run: pipelines and redirections are not supported",
                ));
            }
            m4_cmds::cmd_agent(&state.cwd, true, args, sup, vfs, rbus, out)?;
            Ok(false)
        }
        "ui" => {
            m5_cmds::cmd_ui(args, rbus, out)?;
            Ok(false)
        }
        "browse" => {
            if !is_single || stage.stdin_file.is_some() || stage.stdout_file.is_some() {
                return Err(String::from(
                    "browse: pipelines and redirections are not supported",
                ));
            }
            m5_cmds::cmd_browse(&state.cwd, args, &mut state.jobs, sup, vfs, rbus, out)?;
            Ok(false)
        }
        "term" => {
            if !is_single || stage.stdin_file.is_some() || stage.stdout_file.is_some() {
                return Err(String::from(
                    "term: pipelines and redirections are not supported",
                ));
            }
            m5_cmds::cmd_term(&state.cwd, args, &mut state.jobs, sup, vfs, rbus, out)?;
            Ok(false)
        }
        "files" => {
            if !is_single || stage.stdin_file.is_some() || stage.stdout_file.is_some() {
                return Err(String::from(
                    "files: pipelines and redirections are not supported",
                ));
            }
            m5_cmds::cmd_files(&state.cwd, args, &mut state.jobs, sup, vfs, rbus, out)?;
            Ok(false)
        }
        "audio" => {
            crate::audio_cmds::cmd_audio(&state.cwd, args, rbus, out)?;
            Ok(false)
        }
        "driver" => {
            m5_cmds::cmd_driver(args, rbus, out)?;
            Ok(false)
        }
        "top" => {
            m5_cmds::cmd_top(args, rbus, out)?;
            Ok(false)
        }
        "tar" => {
            m5_cmds::cmd_tar(&state.cwd, args, rbus, out)?;
            Ok(false)
        }
        "vault" => {
            m5_cmds::cmd_vault(args, rbus, out)?;
            Ok(false)
        }
        "sysmon" => {
            if !is_single || stage.stdin_file.is_some() || stage.stdout_file.is_some() {
                return Err(String::from(
                    "sysmon: pipelines and redirections are not supported",
                ));
            }
            m5_cmds::cmd_sysmon(&state.cwd, args, &mut state.jobs, sup, vfs, rbus, out)?;
            Ok(false)
        }
        "settings" => {
            if !is_single || stage.stdin_file.is_some() || stage.stdout_file.is_some() {
                return Err(String::from(
                    "settings: pipelines and redirections are not supported",
                ));
            }
            m5_cmds::cmd_settings(&state.cwd, args, &mut state.jobs, sup, vfs, rbus, out)?;
            Ok(false)
        }
        "store" => {
            if !is_single || stage.stdin_file.is_some() || stage.stdout_file.is_some() {
                return Err(String::from(
                    "store: pipelines and redirections are not supported",
                ));
            }
            m5_cmds::cmd_store(&state.cwd, args, &mut state.jobs, sup, vfs, rbus, out)?;
            Ok(false)
        }
        "editor" => {
            if !is_single || stage.stdin_file.is_some() || stage.stdout_file.is_some() {
                return Err(String::from(
                    "editor: pipelines and redirections are not supported",
                ));
            }
            m5_cmds::cmd_editor(&state.cwd, args, &mut state.jobs, sup, vfs, rbus, out)?;
            Ok(false)
        }
        "hwdiag" => {
            if !is_single || stage.stdin_file.is_some() || stage.stdout_file.is_some() {
                return Err(String::from(
                    "hwdiag: pipelines and redirections are not supported",
                ));
            }
            m5_cmds::cmd_hwdiag(&state.cwd, args, &mut state.jobs, sup, vfs, rbus, out)?;
            Ok(false)
        }
        name @ ("wasm" | "run") => {
            if !is_single || stage.stdin_file.is_some() || stage.stdout_file.is_some() {
                return Err(format!(
                    "{name}: pipelines and redirections are not supported"
                ));
            }
            m21_cmds::dispatch_runner_cmd(name, &state.cwd, args, sup, vfs, rbus, out)?;
            Ok(false)
        }
        "branch" => {
            m19_cmds::cmd_branch(&state.cwd, args, rbus, out)?;
            Ok(false)
        }
        "index" => {
            m19_cmds::cmd_index(&state.cwd, args, rbus, out)?;
            Ok(false)
        }
        "llm" => {
            m19_cmds::cmd_llm(args, rbus, out)?;
            Ok(false)
        }
        "workflow" => {
            m19_cmds::cmd_workflow(&state.cwd, args, rbus, out)?;
            Ok(false)
        }
        "session" => {
            m22_cmds::cmd_session(args, rbus, out)?;
            Ok(false)
        }
        "passwd" => {
            m22_cmds::cmd_passwd(args, rbus, out)?;
            Ok(false)
        }
        "whoami" => {
            m22_cmds::cmd_whoami(args, rbus, out)?;
            Ok(false)
        }
        "useradd" => {
            m22_cmds::cmd_useradd(args, false, rbus, out)?;
            Ok(false)
        }
        "userdel" => {
            m22_cmds::cmd_userdel(args, false, rbus, out)?;
            Ok(false)
        }
        "sudo" => {
            if !is_single || stage.stdin_file.is_some() || stage.stdout_file.is_some() {
                return Err(String::from(
                    "sudo: pipelines and redirections are not supported",
                ));
            }
            if args.len() < 2 {
                return Err(String::from(
                    "usage: sudo <admin_password> <command> [args...]",
                ));
            }
            let admin_user = m22_cmds::verify_sudo_admin(&args[0], rbus)?;
            out.extend_from_slice(format!("[sudo] elevated as {admin_user}\n").as_bytes());
            let sub_cmd = args[1].as_str();
            let sub_args = &args[2..];
            match sub_cmd {
                "useradd" => {
                    m22_cmds::cmd_useradd(sub_args, true, rbus, out)?;
                    Ok(false)
                }
                "userdel" => {
                    m22_cmds::cmd_userdel(sub_args, true, rbus, out)?;
                    Ok(false)
                }
                _ => {
                    let sub_stage = crate::parser::Stage {
                        argv: args[1..].to_vec(),
                        stdin_file: None,
                        stdout_file: None,
                    };
                    execute_stage(&sub_stage, stdin, true, state, history, sup, vfs, rbus, out)
                }
            }
        }
        "eject" => {
            m22_cmds::cmd_eject(args, rbus, out)?;
            Ok(false)
        }
        "keyring" => {
            m22_cmds::cmd_keyring(args, rbus, out)?;
            Ok(false)
        }
        _ => Err(format!("unknown command: {cmd} (try 'help')")),
    }
}

fn write_help(out: &mut Vec<u8>) {
    let text = concat!(
        "Commands:\n",
        "  help                         Show available commands\n",
        "  echo [text...]               Echo text (supports quotes, pipes, >, >>)\n",
        "  ps                           List active processes\n",
        "  mem                          Show free physical frames and heap pages\n",
        "  uptime                       Show kernel ticks since boot\n",
        "  history                      Show command history\n",
        "  pwd / cd [path]              Print or change working directory\n",
        "  ls [path] / cat [path...]    List directory entries or print file contents\n",
        "  mkdir / rm / rmdir / mv      Create, remove, or rename files and directories\n",
        "  stat <path> / df / sync      Inspect metadata, usage, or flush RusticFS\n",
        "  snap <create|list|rollback|delete|diff>  Manage CoW snapshots\n",
        "  grep / wc / head / sort      Text pipeline filters\n",
        "  exec <elf> [arg] [&]         Execute disk-resident ELF64 binary\n",
        "  edit <path>                  Open RusticEdit TUI text editor\n",
        "  jobs / kill <pid> / wait <pid> List, terminate, or wait on background jobs\n",
        "  rbus <list|describe|read|write>  Interact with typed RBus services\n",
        "  grant / grants / revoke      Manage scoped ADR-0002 capability grants\n",
        "  approvals / approve / deny   Review and decide ConfirmationPolicy::Required tickets\n",
        "  audit [limit]                Inspect append-only RBus audit log\n",
        "  net <info|load-trust|allow|clear|dns|get|post>  Capability-scoped TLS/DNS networking\n",
        "  pkg <install|rollback|list>  Manage Ed25519-signed atomic packages\n",
        "  agent <elf> [args...]        Run scoped Ring-3 guest agent over RBus\n",
        "  ui <info|cursor|windows|open|activate|resize|close|demo|tree|action|capture>  Semantic GUI compositor\n",
        "  browse <elf> [bg=1] <args>   Launch isolated Ring-3 browser tab over RBus\n",
        "  term <elf> [bg=1] [args]     Launch interactive graphical terminal over RBus\n",
        "  files <elf> [bg=1] [args]    Launch graphical file & CoW snapshot manager over RBus\n",
        "  audio <info|mixer|volume|mute|chvol|tone|play|mix>  4-channel PCM mixer & WAV playback\n",
        "  vault <status|unlock|lock>   Manage ChaCha20-Poly1305 encrypted /vault container\n",
        "  sysmon [elf] [bg=1]          Launch native Ring-3 System Monitor GUI app\n",
        "  settings [elf] [bg=1]        Launch native Ring-3 RusticOS Settings GUI app\n",
        "  store [elf] [bg=1]           Launch native Ring-3 Graphical App Store & A/B Updater\n",
        "  editor [elf] [bg=1] [path=]  Launch native Ring-3 Graphical Text Editor\n",
        "  hwdiag [elf] [bg=1]          Launch native Ring-3 Hardware Diagnostics GUI app\n",
        "  date                         Show UTC date/time from hardware CMOS RTC\n",
        "  whoami / passwd              Show active user or update KDF password in /etc/shadow.cfg\n",
        "  useradd / userdel / sudo     Manage admin/standard users and elevated commands\n",
        "  eject [/mnt/usb]             Flush and safely unmount removable USB drive\n",
        "  session <status|login|logout|lock|unlock|users>  Manage desktop session auth\n",
        "  install-os                   Install RusticOS (UEFI GPT + FAT32 + RusticFS) to blank disk\n",
        "  poweroff / reboot / exit     Clean ACPI S5 power-off, ACPI reset, or session exit\n",
    );
    out.extend_from_slice(text.as_bytes());
}

fn cmd_ps(sup: &mut impl SupervisorClient, out: &mut Vec<u8>) -> Result<(), String> {
    let info = sup
        .info()
        .map_err(|_| String::from("error: supervisor process list unavailable"))?;
    let capacity = info[3].min(64);
    let mut text = String::new();
    let _ = writeln!(text, "PID  STATE    PREEMPT  PROGRAM");
    for slot in 0..capacity {
        let Ok(entry) = sup.process(slot) else {
            continue;
        };
        let pid = entry[1];
        if pid == 0 {
            continue;
        }
        let _ = writeln!(
            text,
            "{:<4} {:<8} {:<8} {}",
            pid,
            state_name(entry[2]),
            entry[5],
            program_name(entry[7])
        );
    }
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

fn load_filter_input(
    cwd: &str,
    path_arg: Option<&str>,
    stdin: &[u8],
    vfs: &mut impl ShellVfs,
    cmd: &str,
) -> Result<Vec<u8>, String> {
    match path_arg {
        Some(raw) => {
            if !vfs.available() {
                return Err(format!("{cmd}: filesystem unavailable"));
            }
            let target = resolve_path(cwd, raw).map_err(|e| format!("{cmd}: {raw}: {e}"))?;
            vfs.read_to_vec(&target)
                .map_err(|e| format!("{cmd}: {target}: {e}"))
        }
        None => Ok(stdin.to_vec()),
    }
}

fn cmd_grep(
    cwd: &str,
    args: &[String],
    stdin: &[u8],
    vfs: &mut impl ShellVfs,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if args.is_empty() || args.len() > 2 {
        return Err(String::from("usage: grep <pattern> [path]"));
    }
    let pattern = args[0].as_str();
    let bytes = load_filter_input(cwd, args.get(1).map(String::as_str), stdin, vfs, "grep")?;
    let text = String::from_utf8_lossy(&bytes);
    for line in text.lines() {
        if line.contains(pattern) {
            out.extend_from_slice(line.as_bytes());
            out.push(b'\n');
        }
    }
    Ok(())
}

fn cmd_wc(
    cwd: &str,
    args: &[String],
    stdin: &[u8],
    vfs: &mut impl ShellVfs,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if args.len() > 1 {
        return Err(String::from("usage: wc [path]"));
    }
    let bytes = load_filter_input(cwd, args.first().map(String::as_str), stdin, vfs, "wc")?;
    let lines = bytes.iter().filter(|&&b| b == b'\n').count();
    let words = String::from_utf8_lossy(&bytes).split_whitespace().count();
    let byte_count = bytes.len();
    let line = format!("{lines} {words} {byte_count}\n");
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

fn cmd_head(
    cwd: &str,
    args: &[String],
    stdin: &[u8],
    vfs: &mut impl ShellVfs,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let (limit, path_arg): (usize, Option<&str>) = match args {
        [] => (10, None),
        [a] => match a.parse::<usize>() {
            Ok(n) => (n, None),
            Err(_) => (10, Some(a.as_str())),
        },
        [a, b] if a == "-n" => {
            let n = b
                .parse::<usize>()
                .map_err(|_| format!("head: invalid line count '{b}'"))?;
            (n, None)
        }
        [a, b] => {
            let n = a
                .parse::<usize>()
                .map_err(|_| format!("head: invalid line count '{a}'"))?;
            (n, Some(b.as_str()))
        }
        [a, b, c] if a == "-n" => {
            let n = b
                .parse::<usize>()
                .map_err(|_| format!("head: invalid line count '{b}'"))?;
            (n, Some(c.as_str()))
        }
        _ => return Err(String::from("usage: head [n] [path]")),
    };

    let bytes = load_filter_input(cwd, path_arg, stdin, vfs, "head")?;
    let text = String::from_utf8_lossy(&bytes);
    for line in text.lines().take(limit) {
        out.extend_from_slice(line.as_bytes());
        out.push(b'\n');
    }
    Ok(())
}

fn cmd_sort(
    cwd: &str,
    args: &[String],
    stdin: &[u8],
    vfs: &mut impl ShellVfs,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if args.len() > 1 {
        return Err(String::from("usage: sort [path]"));
    }
    let bytes = load_filter_input(cwd, args.first().map(String::as_str), stdin, vfs, "sort")?;
    let text = String::from_utf8_lossy(&bytes);
    let mut lines: Vec<&str> = text.lines().collect();
    lines.sort();
    for line in lines {
        out.extend_from_slice(line.as_bytes());
        out.push(b'\n');
    }
    Ok(())
}

fn state_name(state: u64) -> &'static str {
    match state {
        supervisor::STATE_DORMANT => "dormant",
        supervisor::STATE_READY => "ready",
        supervisor::STATE_RUNNING => "running",
        supervisor::STATE_BLOCKED => "blocked",
        supervisor::STATE_EXITED => "exited",
        _ => "unknown",
    }
}

fn program_name(program: u64) -> &'static str {
    match program {
        runtime::SUPERVISOR => "supervisor",
        runtime::SHELL => "shell",
        runtime::VIRTIO_BLK_DRV => "virtio-blk-drv",
        runtime::VFS_SRV => "vfs-srv",
        runtime::VIRTIO_VSOCK_DRV => "virtio-vsock-drv",
        runtime::RBUS_BROKER => "rbus-broker",
        runtime::MCP_ADAPTER => "mcp-adapter",
        runtime::VIRTIO_RNG_DRV => "virtio-rng-drv",
        runtime::VIRTIO_NET_DRV => "virtio-net-drv",
        runtime::NET_SRV => "net-srv",
        runtime::NVME_DRV => "nvme-drv",
        runtime::COMPOSITOR => "compositor",
        runtime::VIRTIO_INPUT_DRV => "virtio-input-drv",
        runtime::AHCI_DRV => "ahci-drv",
        runtime::E1000E_DRV => "e1000e-drv",
        runtime::XHCI_DRV => "xhci-drv",
        runtime::VIRTIO_GPU_DRV => "virtio-gpu-drv",
        runtime::VIRTIO_SND_DRV => "virtio-snd-drv",
        runtime::RTL8169_DRV => "rtl8169-drv",
        runtime::HDA_DRV => "hda-drv",
        runtime::RAMDISK_DRV => "ramdisk-drv",
        runtime::PS2_DRV => "ps2-drv",
        supervisor::PROGRAM_DISK_APP => "disk-app",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{
        collections::{BTreeMap, BTreeSet},
        string::ToString,
        vec,
    };
    use rustic_sdk::rbus::{
        ActionDesc, ActionMask, AuditEntry, AuditOutcome, CallRequest, CallResponse,
        DEFAULT_BOOT_GEN, GrantId, GrantIssuePayload, GrantRecord, ParamDesc, ParamType, RBusError,
        ServiceDesc, SubjectId, Value,
    };
    use rustic_sdk::vfs::{
        DiffEntry, DiffKind, DirEntry, FileKind, FsStats, SnapshotInfo, Stat, VfsError,
    };

    #[derive(Clone)]
    struct MockFsState {
        dirs: BTreeSet<String>,
        files: BTreeMap<String, Vec<u8>>,
    }

    struct MockVfs {
        state: MockFsState,
        snaps: BTreeMap<String, (u64, u64, MockFsState)>,
        next_snap_id: u64,
        generation: u64,
        synced: usize,
        next_vmo: u64,
        last_exec_elf: Option<String>,
        last_exec_arg: Option<Vec<u8>>,
    }

    impl MockVfs {
        fn new() -> Self {
            let mut dirs = BTreeSet::new();
            dirs.insert(String::from("/"));
            dirs.insert(String::from("/bin"));
            let mut files = BTreeMap::new();
            files.insert(String::from("/bin/edit.elf"), b"\x7fELFedit".to_vec());
            files.insert(
                String::from("/bin/disk-probe.elf"),
                b"\x7fELFprobe".to_vec(),
            );
            Self {
                state: MockFsState { dirs, files },
                snaps: BTreeMap::new(),
                next_snap_id: 1,
                generation: 1,
                synced: 0,
                next_vmo: 100,
                last_exec_elf: None,
                last_exec_arg: None,
            }
        }

        fn parent_of(path: &str) -> &str {
            match path.rfind('/') {
                Some(0) | None => "/",
                Some(idx) => &path[..idx],
            }
        }

        fn name_of(path: &str) -> &str {
            match path.rfind('/') {
                Some(idx) => &path[idx + 1..],
                None => path,
            }
        }
    }

    impl ShellVfs for MockVfs {
        fn available(&self) -> bool {
            true
        }

        fn read_to_vec(&mut self, path: &str) -> Result<Vec<u8>, VfsError> {
            if self.state.dirs.contains(path) {
                return Err(VfsError::IsDirectory);
            }
            self.state
                .files
                .get(path)
                .cloned()
                .ok_or(VfsError::NotFound)
        }

        fn write_all(&mut self, path: &str, data: &[u8], append: bool) -> Result<(), VfsError> {
            if self.state.dirs.contains(path) {
                return Err(VfsError::IsDirectory);
            }
            let parent = Self::parent_of(path);
            if !self.state.dirs.contains(parent) {
                return Err(VfsError::NotFound);
            }
            let entry = self.state.files.entry(path.to_string()).or_default();
            if !append {
                entry.clear();
            }
            entry.extend_from_slice(data);
            self.generation += 1;
            Ok(())
        }

        fn stat(&mut self, path: &str) -> Result<Stat, VfsError> {
            if self.state.dirs.contains(path) {
                return Ok(Stat {
                    ino: 1,
                    kind: FileKind::Directory,
                    size: 0,
                    blocks: 0,
                    mode: 0o755,
                    links: 2,
                    generation: self.generation,
                    created_tick: 0,
                    modified_tick: 0,
                });
            }
            let data = self.state.files.get(path).ok_or(VfsError::NotFound)?;
            Ok(Stat {
                ino: 2,
                kind: FileKind::File,
                size: data.len() as u64,
                blocks: 1,
                mode: 0o644,
                links: 1,
                generation: self.generation,
                created_tick: 0,
                modified_tick: 0,
            })
        }

        fn readdir(&mut self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
            if self.state.files.contains_key(path) {
                return Err(VfsError::NotDirectory);
            }
            if !self.state.dirs.contains(path) {
                return Err(VfsError::NotFound);
            }
            let mut entries = Vec::new();
            for d in &self.state.dirs {
                if d != "/" && Self::parent_of(d) == path {
                    entries.push(DirEntry {
                        name: Self::name_of(d).to_string(),
                        ino: 10,
                        kind: FileKind::Directory,
                        size: 0,
                    });
                }
            }
            for (f, data) in &self.state.files {
                if Self::parent_of(f) == path {
                    entries.push(DirEntry {
                        name: Self::name_of(f).to_string(),
                        ino: 20,
                        kind: FileKind::File,
                        size: data.len() as u64,
                    });
                }
            }
            Ok(entries)
        }

        fn mkdir(&mut self, path: &str) -> Result<u64, VfsError> {
            if self.state.dirs.contains(path) || self.state.files.contains_key(path) {
                return Err(VfsError::AlreadyExists);
            }
            if !self.state.dirs.contains(Self::parent_of(path)) {
                return Err(VfsError::NotFound);
            }
            self.state.dirs.insert(path.to_string());
            self.generation += 1;
            Ok(10)
        }

        fn unlink(&mut self, path: &str) -> Result<(), VfsError> {
            if self.state.dirs.contains(path) {
                return Err(VfsError::IsDirectory);
            }
            self.state.files.remove(path).ok_or(VfsError::NotFound)?;
            self.generation += 1;
            Ok(())
        }

        fn rmdir(&mut self, path: &str) -> Result<(), VfsError> {
            if path == "/" {
                return Err(VfsError::Busy);
            }
            if !self.state.dirs.contains(path) {
                return Err(VfsError::NotFound);
            }
            let prefix = format!("{path}/");
            if self.state.dirs.iter().any(|d| d.starts_with(&prefix))
                || self.state.files.keys().any(|f| f.starts_with(&prefix))
            {
                return Err(VfsError::NotEmpty);
            }
            self.state.dirs.remove(path);
            Ok(())
        }

        fn rename(&mut self, old: &str, new: &str) -> Result<(), VfsError> {
            let data = self.state.files.remove(old).ok_or(VfsError::NotFound)?;
            self.state.files.insert(new.to_string(), data);
            Ok(())
        }

        fn sync_path(&mut self, _path: &str) -> Result<(), VfsError> {
            self.synced += 1;
            Ok(())
        }

        fn statfs(&mut self, _path: &str) -> Result<FsStats, VfsError> {
            Ok(FsStats {
                block_size: 4096,
                total_blocks: 16384,
                used_blocks: 128,
                free_blocks: 16256,
                generation: self.generation,
                snapshot_count: self.snaps.len() as u32,
            })
        }

        fn snap_create(&mut self, _path: &str, name: &str) -> Result<(u64, u64), VfsError> {
            if self.snaps.contains_key(name) {
                return Err(VfsError::SnapshotExists);
            }
            let id = self.next_snap_id;
            self.next_snap_id += 1;
            self.snaps
                .insert(name.to_string(), (id, self.generation, self.state.clone()));
            Ok((id, self.generation))
        }

        fn snap_list(&mut self, _path: &str) -> Result<Vec<SnapshotInfo>, VfsError> {
            Ok(self
                .snaps
                .iter()
                .map(|(name, (id, generation, _))| SnapshotInfo {
                    id: *id,
                    name: name.clone(),
                    root_tree_block: 1,
                    generation: *generation,
                    created_tick: 0,
                })
                .collect())
        }

        fn snap_rollback(&mut self, _path: &str, name: &str) -> Result<(), VfsError> {
            let (_, _, saved) = self
                .snaps
                .get(name)
                .ok_or(VfsError::SnapshotNotFound)?
                .clone();
            self.state = saved;
            self.generation += 1;
            Ok(())
        }

        fn snap_delete(&mut self, _path: &str, name: &str) -> Result<(), VfsError> {
            self.snaps.remove(name).ok_or(VfsError::SnapshotNotFound)?;
            Ok(())
        }

        fn snap_diff(
            &mut self,
            _path: &str,
            from: Option<&str>,
            to: Option<&str>,
        ) -> Result<Vec<DiffEntry>, VfsError> {
            let lhs = match from {
                Some(name) => {
                    &self
                        .snaps
                        .get(name)
                        .ok_or(VfsError::SnapshotNotFound)?
                        .2
                        .files
                }
                None => &self.state.files,
            };
            let rhs = match to {
                Some(name) => {
                    &self
                        .snaps
                        .get(name)
                        .ok_or(VfsError::SnapshotNotFound)?
                        .2
                        .files
                }
                None => &self.state.files,
            };
            let mut out = Vec::new();
            for (k, v) in rhs {
                match lhs.get(k) {
                    None => out.push(DiffEntry {
                        path: k.clone(),
                        ino: 2,
                        kind: DiffKind::Added,
                        file_kind: FileKind::File,
                    }),
                    Some(prev) if prev != v => out.push(DiffEntry {
                        path: k.clone(),
                        ino: 2,
                        kind: DiffKind::Modified,
                        file_kind: FileKind::File,
                    }),
                    _ => {}
                }
            }
            for k in lhs.keys() {
                if !rhs.contains_key(k) {
                    out.push(DiffEntry {
                        path: k.clone(),
                        ino: 2,
                        kind: DiffKind::Removed,
                        file_kind: FileKind::File,
                    });
                }
            }
            Ok(out)
        }

        fn prepare_exec_vmos(
            &mut self,
            elf_path: &str,
            arg: Option<&[u8]>,
        ) -> Result<ExecVmoBundle, VfsError> {
            let elf = self.state.files.get(elf_path).ok_or(VfsError::NotFound)?;
            let elf_vmo = self.next_vmo;
            self.next_vmo += 1;
            let (arg_vmo, arg_len) = match arg {
                Some(b) if !b.is_empty() => {
                    let h = self.next_vmo;
                    self.next_vmo += 1;
                    (h, b.len())
                }
                _ => (0, 0),
            };
            self.last_exec_elf = Some(elf_path.to_string());
            self.last_exec_arg = arg.map(|b| b.to_vec());
            Ok(ExecVmoBundle {
                elf_vmo,
                elf_len: elf.len(),
                arg_vmo,
                arg_len,
            })
        }
    }

    struct FakeSup {
        exited: bool,
        next_pid: u64,
        last_flags: Option<u64>,
        poll_states: BTreeMap<u64, ChildStatus>,
        killed: Vec<u64>,
    }

    impl FakeSup {
        fn new() -> Self {
            Self {
                exited: false,
                next_pid: 10,
                last_flags: None,
                poll_states: BTreeMap::new(),
                killed: Vec::new(),
            }
        }
    }

    impl SupervisorClient for FakeSup {
        fn info(&mut self) -> Result<[u64; 8], ClientError> {
            Ok([supervisor::OK, 123, 4096, 14, 14, 3, 2, 0])
        }

        fn process(&mut self, slot: u64) -> Result<[u64; 8], ClientError> {
            match slot {
                0 => Ok([
                    supervisor::OK,
                    1,
                    supervisor::STATE_BLOCKED,
                    0,
                    0,
                    5,
                    0,
                    runtime::SUPERVISOR,
                ]),
                1 => Ok([
                    supervisor::OK,
                    2,
                    supervisor::STATE_RUNNING,
                    0,
                    0,
                    2,
                    1,
                    runtime::SHELL,
                ]),
                2 => Ok([
                    supervisor::OK,
                    3,
                    supervisor::STATE_BLOCKED,
                    0,
                    0,
                    1,
                    1,
                    runtime::VIRTIO_BLK_DRV,
                ]),
                3 => Ok([
                    supervisor::OK,
                    4,
                    supervisor::STATE_BLOCKED,
                    0,
                    0,
                    1,
                    1,
                    runtime::VFS_SRV,
                ]),
                4 => Ok([
                    supervisor::OK,
                    5,
                    supervisor::STATE_BLOCKED,
                    0,
                    0,
                    1,
                    1,
                    runtime::VIRTIO_VSOCK_DRV,
                ]),
                5 => Ok([
                    supervisor::OK,
                    6,
                    supervisor::STATE_BLOCKED,
                    0,
                    0,
                    1,
                    1,
                    runtime::RBUS_BROKER,
                ]),
                6 => Ok([
                    supervisor::OK,
                    7,
                    supervisor::STATE_BLOCKED,
                    0,
                    0,
                    1,
                    1,
                    runtime::MCP_ADAPTER,
                ]),
                7 => Ok([
                    supervisor::OK,
                    8,
                    supervisor::STATE_RUNNING,
                    0,
                    0,
                    0,
                    1,
                    supervisor::PROGRAM_DISK_APP,
                ]),
                8 => Ok([
                    supervisor::OK,
                    9,
                    supervisor::STATE_BLOCKED,
                    0,
                    0,
                    0,
                    1,
                    runtime::VIRTIO_RNG_DRV,
                ]),
                9 => Ok([
                    supervisor::OK,
                    10,
                    supervisor::STATE_BLOCKED,
                    0,
                    0,
                    0,
                    1,
                    runtime::VIRTIO_NET_DRV,
                ]),
                10 => Ok([
                    supervisor::OK,
                    11,
                    supervisor::STATE_BLOCKED,
                    0,
                    0,
                    0,
                    1,
                    runtime::NET_SRV,
                ]),
                11 => Ok([
                    supervisor::OK,
                    12,
                    supervisor::STATE_BLOCKED,
                    0,
                    0,
                    0,
                    1,
                    runtime::NVME_DRV,
                ]),
                12 => Ok([
                    supervisor::OK,
                    13,
                    supervisor::STATE_BLOCKED,
                    0,
                    0,
                    0,
                    1,
                    runtime::COMPOSITOR,
                ]),
                13 => Ok([
                    supervisor::OK,
                    14,
                    supervisor::STATE_BLOCKED,
                    0,
                    0,
                    0,
                    1,
                    runtime::VIRTIO_INPUT_DRV,
                ]),
                _ => Ok([supervisor::OK, 0, 0, 0, 0, 0, 0, 0]),
            }
        }

        fn request_exit(&mut self) -> Result<(), ClientError> {
            self.exited = true;
            Ok(())
        }

        fn exec_vmo(
            &mut self,
            _bundle: ExecVmoBundle,
            flags: u64,
        ) -> Result<ExecOutcome, ClientError> {
            let pid = self.next_pid;
            self.next_pid += 1;
            self.last_flags = Some(flags);
            if flags & supervisor::EXEC_FLAG_FOREGROUND == 0 {
                self.poll_states.insert(pid, ChildStatus::Running);
                Ok(ExecOutcome {
                    pid,
                    exit_kind: 0,
                    exit_code: 0,
                })
            } else {
                Ok(ExecOutcome {
                    pid,
                    exit_kind: supervisor::EXIT_CODE,
                    exit_code: 0,
                })
            }
        }

        fn spawn_rbus(&mut self, _bundle: ExecVmoBundle) -> Result<u64, ClientError> {
            let pid = self.next_pid;
            self.next_pid += 1;
            Ok(pid)
        }

        fn start_wait(&mut self, pid: u64, flags: u64) -> Result<ExecOutcome, ClientError> {
            self.last_flags = Some(flags);
            Ok(ExecOutcome {
                pid,
                exit_kind: supervisor::EXIT_CODE,
                exit_code: 0,
            })
        }

        fn kill_child(&mut self, pid: u64) -> Result<(), ClientError> {
            if pid <= 4 {
                return Err(ClientError);
            }
            self.killed.push(pid);
            self.poll_states.remove(&pid);
            Ok(())
        }

        fn poll_child(&mut self, pid: u64) -> Result<ChildStatus, ClientError> {
            self.poll_states.get(&pid).copied().ok_or(ClientError)
        }

        fn wait_child(&mut self, pid: u64) -> Result<(u64, u64), ClientError> {
            if pid <= 4 {
                return Err(ClientError);
            }
            match self.poll_states.remove(&pid) {
                Some(ChildStatus::Exited {
                    exit_kind,
                    exit_code,
                }) => Ok((exit_kind, exit_code)),
                Some(ChildStatus::Running) => Ok((supervisor::EXIT_CODE, 0)),
                None => Err(ClientError),
            }
        }

        fn services(&mut self) -> Result<ServiceInfo, ClientError> {
            Ok(ServiceInfo {
                rbus_ep: 99,
                mcp_pid: 7,
                rbus_pid: 6,
                vsock_pid: 5,
                net_srv_pid: 11,
                compositor_pid: 13,
            })
        }
    }

    struct StubRBus {
        grants: Vec<GrantRecord>,
        audit: Vec<AuditEntry>,
    }

    impl StubRBus {
        fn new() -> Self {
            Self {
                grants: Vec::new(),
                audit: vec![
                    AuditEntry {
                        seq: 1,
                        tick: 50,
                        subject: SubjectId::new(DEFAULT_BOOT_GEN, 7),
                        grant_id: Some(GrantId(1)),
                        service: String::from("vfs"),
                        action: String::from("read"),
                        resource: String::from("/work/alpha/doc.txt"),
                        outcome: AuditOutcome::Allowed,
                        detail: String::from("ok"),
                    },
                    AuditEntry {
                        seq: 2,
                        tick: 51,
                        subject: SubjectId::new(DEFAULT_BOOT_GEN, 7),
                        grant_id: None,
                        service: String::from("vfs"),
                        action: String::from("read"),
                        resource: String::from("/work/beta/secret.txt"),
                        outcome: AuditOutcome::Denied,
                        detail: String::from("outside scope"),
                    },
                ],
            }
        }
    }

    impl ShellRBus for StubRBus {
        fn available(&self) -> bool {
            true
        }

        fn mcp_pid(&self) -> u64 {
            7
        }

        fn clock_ticks(&self) -> u64 {
            100
        }

        fn list(&mut self) -> Result<Vec<String>, RBusError> {
            Ok(vec![
                String::from("vfs"),
                String::from("snap"),
                String::from("audit"),
            ])
        }

        fn describe(&mut self, service: &str) -> Result<ServiceDesc, RBusError> {
            Ok(ServiceDesc {
                name: String::from(service),
                version: String::from("1.0"),
                description: String::from("test service"),
                actions: vec![ActionDesc {
                    name: String::from("read"),
                    description: String::from("read file"),
                    required_action: ActionMask::READ,
                    params: vec![ParamDesc {
                        name: String::from("path"),
                        kind: ParamType::Str,
                        required: true,
                        description: String::from("path"),
                    }],
                }],
            })
        }

        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            match req.action.as_str() {
                "read" => Ok(CallResponse {
                    status: Ok(()),
                    new_version: Some(1),
                    payload: Value::Map(vec![
                        (String::from("content"), Value::Str(String::from("hello\n"))),
                        (String::from("version"), Value::U64(1)),
                    ]),
                    audit_seq: 3,
                }),
                "write" => Ok(CallResponse {
                    status: Ok(()),
                    new_version: Some(3),
                    payload: Value::Map(vec![(String::from("version"), Value::U64(3))]),
                    audit_seq: 4,
                }),
                _ => Err(RBusError::NotFound),
            }
        }

        fn grant_issue(&mut self, payload: &GrantIssuePayload) -> Result<GrantId, RBusError> {
            let id = GrantId((self.grants.len() + 1) as u64);
            self.grants.push(GrantRecord {
                id,
                subject: payload.subject,
                scope: payload.scope.clone(),
                actions: payload.actions,
                autonomy: payload.autonomy,
                confirmation: payload.confirmation,
                issued_tick: 100,
                expires_tick: payload.expires_tick,
                generation: id.raw(),
                revoked: false,
                revoked_tick: None,
                snapshot_name: payload.snapshot_name.clone(),
            });
            Ok(id)
        }

        fn grant_revoke(&mut self, id: GrantId) -> Result<(), RBusError> {
            let g = self
                .grants
                .iter_mut()
                .find(|g| g.id == id)
                .ok_or(RBusError::NotFound)?;
            g.revoked = true;
            Ok(())
        }

        fn revoke_subject(&mut self, subject: SubjectId) -> Result<u64, RBusError> {
            let mut n = 0;
            for g in &mut self.grants {
                if g.subject == subject && !g.revoked {
                    g.revoked = true;
                    n += 1;
                }
            }
            Ok(n)
        }

        fn grant_list(&mut self) -> Result<Vec<GrantRecord>, RBusError> {
            Ok(self.grants.clone())
        }

        fn audit_tail(&mut self, max_entries: usize) -> Result<Vec<AuditEntry>, RBusError> {
            let start = self.audit.len().saturating_sub(max_entries);
            Ok(self.audit[start..].to_vec())
        }
    }

    fn run_str(
        line: &str,
        state: &mut ShellState,
        hist: &[&str],
        sup: &mut FakeSup,
        vfs: &mut MockVfs,
    ) -> (String, bool) {
        let mut rbus = StubRBus::new();
        let res = execute_line(line, state, hist, sup, vfs, &mut rbus);
        (String::from_utf8(res.output).unwrap(), res.should_exit)
    }

    #[test]
    fn executes_existing_builtins_and_ps_programs() {
        let mut state = ShellState::new();
        let mut sup = FakeSup::new();
        let mut vfs = MockVfs::new();

        let (out, exit) = run_str("echo hello-v2", &mut state, &[], &mut sup, &mut vfs);
        assert!(!exit);
        assert_eq!(out, "hello-v2\n");

        let (out, _) = run_str("uptime", &mut state, &[], &mut sup, &mut vfs);
        assert_eq!(out, "uptime: 123 ticks\n");

        let (out, _) = run_str("mem", &mut state, &[], &mut sup, &mut vfs);
        assert_eq!(out, "free_frames=4096 heap_pages=2 ipc_channels=3\n");

        let (out, _) = run_str("ps", &mut state, &[], &mut sup, &mut vfs);
        for name in [
            "supervisor",
            "shell",
            "virtio-blk-drv",
            "vfs-srv",
            "virtio-vsock-drv",
            "rbus-broker",
            "mcp-adapter",
            "virtio-rng-drv",
            "virtio-net-drv",
            "net-srv",
            "nvme-drv",
            "compositor",
            "virtio-input-drv",
            "disk-app",
        ] {
            assert!(out.contains(name), "missing {name} in:\n{out}");
        }

        let (out, _) = run_str(
            "history",
            &mut state,
            &["help", "echo hello-v2"],
            &mut sup,
            &mut vfs,
        );
        assert!(out.contains("1  help"));
        assert!(out.contains("2  echo hello-v2"));

        let (out, exit) = run_str("exit", &mut state, &[], &mut sup, &mut vfs);
        assert!(exit);
        assert!(sup.exited);
        assert!(out.contains("shutting down"));
    }

    #[test]
    fn executes_pipelines_redirections_relative_paths_and_snapshots() {
        let mut state = ShellState::new();
        let mut sup = FakeSup::new();
        let mut vfs = MockVfs::new();

        run_str("mkdir /work", &mut state, &[], &mut sup, &mut vfs);
        run_str("cd work", &mut state, &[], &mut sup, &mut vfs);
        let (pwd, _) = run_str("pwd", &mut state, &[], &mut sup, &mut vfs);
        assert_eq!(pwd, "/work\n");

        run_str("echo zeta > notes.txt", &mut state, &[], &mut sup, &mut vfs);
        run_str(
            "echo alpha >> notes.txt",
            &mut state,
            &[],
            &mut sup,
            &mut vfs,
        );
        run_str(
            "echo beta >> notes.txt",
            &mut state,
            &[],
            &mut sup,
            &mut vfs,
        );

        let (piped, _) = run_str(
            "cat notes.txt | sort | head 2 | grep alpha | wc",
            &mut state,
            &[],
            &mut sup,
            &mut vfs,
        );
        assert_eq!(piped, "1 1 6\n");

        let (from_in, _) = run_str("grep beta < notes.txt", &mut state, &[], &mut sup, &mut vfs);
        assert_eq!(from_in, "beta\n");

        let (snap_out, _) = run_str("snap create v1", &mut state, &[], &mut sup, &mut vfs);
        assert!(snap_out.contains("snapshot 'v1' created"));
        let (snap_ls, _) = run_str("snap list", &mut state, &[], &mut sup, &mut vfs);
        assert!(snap_ls.contains("v1"));

        run_str(
            "echo mutated > notes.txt",
            &mut state,
            &[],
            &mut sup,
            &mut vfs,
        );
        let (diff, _) = run_str("snap diff v1", &mut state, &[], &mut sup, &mut vfs);
        assert!(diff.contains("M file /work/notes.txt"));

        run_str("snap rollback v1", &mut state, &[], &mut sup, &mut vfs);
        let (restored, _) = run_str("cat /work/notes.txt", &mut state, &[], &mut sup, &mut vfs);
        assert_eq!(restored, "zeta\nalpha\nbeta\n");

        let (snap_del, _) = run_str("snap delete v1", &mut state, &[], &mut sup, &mut vfs);
        assert!(snap_del.contains("deleted snapshot 'v1'"));
        let (snap_empty, _) = run_str("snap list", &mut state, &[], &mut sup, &mut vfs);
        assert_eq!(snap_empty, "(no snapshots)\n");

        let (ls_out, _) = run_str("ls ..", &mut state, &[], &mut sup, &mut vfs);
        assert!(ls_out.contains("work/"));
        assert!(ls_out.contains("bin/"));

        run_str("sync", &mut state, &[], &mut sup, &mut vfs);
        assert_eq!(vfs.synced, 1);

        let (df_out, _) = run_str("df", &mut state, &[], &mut sup, &mut vfs);
        assert!(df_out.contains("total_blocks=16384"));

        run_str(
            "mv notes.txt moved.txt",
            &mut state,
            &[],
            &mut sup,
            &mut vfs,
        );
        let (stat_out, _) = run_str("stat moved.txt", &mut state, &[], &mut sup, &mut vfs);
        assert!(stat_out.contains("path: /work/moved.txt"));
        run_str("rm moved.txt", &mut state, &[], &mut sup, &mut vfs);
        run_str("cd ..", &mut state, &[], &mut sup, &mut vfs);
        run_str("rmdir work", &mut state, &[], &mut sup, &mut vfs);
    }

    #[test]
    fn executes_edit_background_exec_jobs_and_kill() {
        let mut state = ShellState::new();
        let mut sup = FakeSup::new();
        let mut vfs = MockVfs::new();

        // `edit` launches `/bin/edit.elf` in foreground with console + VFS and resolved path arg.
        run_str("mkdir /work", &mut state, &[], &mut sup, &mut vfs);
        run_str("cd /work", &mut state, &[], &mut sup, &mut vfs);
        let (out, _) = run_str("edit edited.txt", &mut state, &[], &mut sup, &mut vfs);
        assert_eq!(out, "");
        assert_eq!(vfs.last_exec_elf.as_deref(), Some("/bin/edit.elf"));
        assert_eq!(
            vfs.last_exec_arg.as_deref(),
            Some(b"/work/edited.txt".as_slice())
        );
        assert_eq!(
            sup.last_flags,
            Some(
                supervisor::EXEC_FLAG_FOREGROUND
                    | supervisor::EXEC_FLAG_CONSOLE
                    | supervisor::EXEC_FLAG_VFS
            )
        );

        // Background `exec ... &` records job without console flag.
        let (bg_out, _) = run_str(
            "exec /bin/disk-probe.elf seed1 &",
            &mut state,
            &[],
            &mut sup,
            &mut vfs,
        );
        assert!(bg_out.contains("[1] pid=11"));
        assert_eq!(sup.last_flags, Some(supervisor::EXEC_FLAG_VFS));

        let (jobs_running, _) = run_str("jobs", &mut state, &[], &mut sup, &mut vfs);
        assert!(jobs_running.contains("[1] pid=11 running"));

        // Mark job exited and verify `jobs` reports completion and prunes it.
        sup.poll_states.insert(
            11,
            ChildStatus::Exited {
                exit_kind: supervisor::EXIT_CODE,
                exit_code: 0,
            },
        );
        let (jobs_done, _) = run_str("jobs", &mut state, &[], &mut sup, &mut vfs);
        assert!(jobs_done.contains("exited (code=0)"));
        let (jobs_empty, _) = run_str("jobs", &mut state, &[], &mut sup, &mut vfs);
        assert_eq!(jobs_empty, "(no jobs)\n");

        // Launch another background job and kill it explicitly.
        run_str(
            "exec /bin/disk-probe.elf &",
            &mut state,
            &[],
            &mut sup,
            &mut vfs,
        );
        let (kill_out, _) = run_str("kill 12", &mut state, &[], &mut sup, &mut vfs);
        assert_eq!(kill_out, "killed pid=12\n");
        assert_eq!(sup.killed, vec![12]);
        assert!(state.jobs.entries().is_empty());

        // Launch a background job and wait for clean completion.
        run_str(
            "exec /bin/disk-probe.elf &",
            &mut state,
            &[],
            &mut sup,
            &mut vfs,
        );
        let (wait_out, _) = run_str("wait 13", &mut state, &[], &mut sup, &mut vfs);
        assert_eq!(wait_out, "pid=13 exited (code=0)\n");
        assert!(state.jobs.entries().is_empty());
    }

    #[test]
    fn executes_rbus_grant_revoke_and_piped_audit_commands() {
        let mut state = ShellState::new();
        let mut sup = FakeSup::new();
        let mut vfs = MockVfs::new();
        let mut rbus = StubRBus::new();

        let list = execute_line("rbus list", &mut state, &[], &mut sup, &mut vfs, &mut rbus);
        assert_eq!(
            String::from_utf8(list.output).unwrap(),
            "vfs\nsnap\naudit\n"
        );

        let grant = execute_line(
            "grant mcp /work/alpha read,write,snapshot ttl=60000 snap=agent-base",
            &mut state,
            &[],
            &mut sup,
            &mut vfs,
            &mut rbus,
        );
        assert!(
            String::from_utf8(grant.output)
                .unwrap()
                .contains("grant 1 issued")
        );

        let write = execute_line(
            "rbus write /work/alpha/doc.txt \"human override\"",
            &mut state,
            &[],
            &mut sup,
            &mut vfs,
            &mut rbus,
        );
        assert!(
            String::from_utf8(write.output)
                .unwrap()
                .contains("new_version=3")
        );

        let revoke = execute_line("revoke mcp", &mut state, &[], &mut sup, &mut vfs, &mut rbus);
        assert!(
            String::from_utf8(revoke.output)
                .unwrap()
                .contains("revoked")
        );

        let piped_audit = execute_line(
            "audit 20 | grep denied",
            &mut state,
            &[],
            &mut sup,
            &mut vfs,
            &mut rbus,
        );
        let piped_text = String::from_utf8(piped_audit.output).unwrap();
        assert!(piped_text.contains("/work/beta/secret.txt"));
        assert!(!piped_text.contains("outcome=allowed"));
    }
}
