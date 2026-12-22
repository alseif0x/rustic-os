// SPDX-License-Identifier: Apache-2.0
//! Background job tracking and disk-ELF execution commands (`exec`, `edit`, `jobs`, `kill`).

use alloc::{format, string::String, vec::Vec};
use core::fmt::Write;
use rustic_sdk::{
    abi::supervisor,
    rbus::{DEFAULT_BOOT_GEN, SubjectId},
};

use crate::{
    commands::{ChildStatus, SupervisorClient},
    fs_cmds::{ShellVfs, resolve_path},
    rbus_cmds::ShellRBus,
};

/// Canonical VFS path of the standalone disk-resident TUI text editor.
pub const EDIT_BINARY_PATH: &str = "/bin/edit.elf";

/// Tracked background process launched by the shell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobEntry {
    pub id: u64,
    pub pid: u64,
    pub command: String,
}

/// Shell-owned table of active background jobs.
#[derive(Default)]
pub struct JobTable {
    next_id: u64,
    entries: Vec<JobEntry>,
}

impl JobTable {
    pub const fn new() -> Self {
        Self {
            next_id: 1,
            entries: Vec::new(),
        }
    }

    /// Registers a newly started background process and returns its shell job id.
    pub fn record(&mut self, pid: u64, command: String) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.entries.push(JobEntry { id, pid, command });
        id
    }

    /// Removes a tracked job by PID if present.
    pub fn remove_pid(&mut self, pid: u64) -> bool {
        if let Some(pos) = self.entries.iter().position(|j| j.pid == pid) {
            self.entries.remove(pos);
            true
        } else {
            false
        }
    }

    /// Returns currently tracked background jobs.
    pub fn entries(&self) -> &[JobEntry] {
        &self.entries
    }
}

/// Formats an exit status `(exit_kind, exit_code)` from supervisor replies.
pub fn format_exit(exit_kind: u64, exit_code: u64) -> String {
    match exit_kind {
        supervisor::EXIT_CODE => format!("code={exit_code}"),
        supervisor::EXIT_FAULT => format!("fault=vector {exit_code}"),
        supervisor::EXIT_KILLED => String::from("killed"),
        _ => format!("kind={exit_kind} code={exit_code}"),
    }
}

/// Executes `exec <elf_path> [arg]` in foreground or background (`&`).
pub fn cmd_exec(
    cwd: &str,
    args: &[String],
    background: bool,
    jobs: &mut JobTable,
    sup: &mut impl SupervisorClient,
    vfs: &mut impl ShellVfs,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if args.is_empty() || args.len() > 2 {
        return Err(String::from("usage: exec <elf_path> [arg] [&]"));
    }
    if !vfs.available() {
        return Err(String::from("exec: filesystem unavailable"));
    }
    let elf_path = resolve_path(cwd, &args[0]).map_err(|e| format!("exec: {}: {e}", args[0]))?;
    let arg = args.get(1).map(String::as_str);
    let bundle = vfs
        .prepare_exec_vmos(&elf_path, arg.map(str::as_bytes))
        .map_err(|e| format!("exec: {elf_path}: {e}"))?;

    let flags = if background {
        supervisor::EXEC_FLAG_VFS
    } else {
        supervisor::EXEC_FLAG_FOREGROUND | supervisor::EXEC_FLAG_CONSOLE | supervisor::EXEC_FLAG_VFS
    };

    let outcome = sup
        .exec_vmo(bundle, flags)
        .map_err(|_| format!("exec: supervisor refused to launch {elf_path}"))?;

    let mut text = String::new();
    if background {
        let label = match arg {
            Some(a) => format!("{elf_path} {a}"),
            None => elf_path,
        };
        let job_id = jobs.record(outcome.pid, label.clone());
        let _ = writeln!(text, "[{job_id}] pid={} {label}", outcome.pid);
    } else {
        let _ = writeln!(
            text,
            "pid={} exited ({})",
            outcome.pid,
            format_exit(outcome.exit_kind, outcome.exit_code)
        );
    }
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

/// Launches `/bin/edit.elf` in the foreground with console + VFS access on `<path>`.
pub fn cmd_edit(
    cwd: &str,
    args: &[String],
    sup: &mut impl SupervisorClient,
    vfs: &mut impl ShellVfs,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if args.len() != 1 {
        return Err(String::from("usage: edit <path>"));
    }
    if !vfs.available() {
        return Err(String::from("edit: filesystem unavailable"));
    }
    let target = resolve_path(cwd, &args[0]).map_err(|e| format!("edit: {}: {e}", args[0]))?;
    let bundle = vfs
        .prepare_exec_vmos(EDIT_BINARY_PATH, Some(target.as_bytes()))
        .map_err(|e| format!("edit: {EDIT_BINARY_PATH}: {e}"))?;

    let flags = supervisor::EXEC_FLAG_FOREGROUND
        | supervisor::EXEC_FLAG_CONSOLE
        | supervisor::EXEC_FLAG_VFS;
    let outcome = sup
        .exec_vmo(bundle, flags)
        .map_err(|_| String::from("edit: failed to launch editor"))?;

    if outcome.exit_kind != supervisor::EXIT_CODE || outcome.exit_code != 0 {
        let msg = format!(
            "edit: exited abnormally ({})\n",
            format_exit(outcome.exit_kind, outcome.exit_code)
        );
        out.extend_from_slice(msg.as_bytes());
    }
    Ok(())
}

/// Lists tracked background jobs, polling completion status via `supervisor::POLL_CHILD`.
pub fn cmd_jobs(
    args: &[String],
    jobs: &mut JobTable,
    sup: &mut impl SupervisorClient,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !args.is_empty() {
        return Err(String::from("usage: jobs"));
    }
    let mut text = String::new();
    if jobs.entries.is_empty() {
        let _ = writeln!(text, "(no jobs)");
        out.extend_from_slice(text.as_bytes());
        return Ok(());
    }

    let mut still_running = Vec::new();
    for job in core::mem::take(&mut jobs.entries) {
        match sup.poll_child(job.pid) {
            Ok(ChildStatus::Running) => {
                let _ = writeln!(text, "[{}] pid={} running {}", job.id, job.pid, job.command);
                still_running.push(job);
            }
            Ok(ChildStatus::Exited {
                exit_kind,
                exit_code,
            }) => {
                let _ = writeln!(
                    text,
                    "[{}] pid={} exited ({}) {}",
                    job.id,
                    job.pid,
                    format_exit(exit_kind, exit_code),
                    job.command
                );
            }
            Err(_) => {
                let _ = writeln!(text, "[{}] pid={} done {}", job.id, job.pid, job.command);
            }
        }
    }
    jobs.entries = still_running;
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

/// Terminates a user-spawned child process via `supervisor::KILL_CHILD`.
pub fn cmd_kill(
    args: &[String],
    jobs: &mut JobTable,
    sup: &mut impl SupervisorClient,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if args.len() != 1 {
        return Err(String::from("usage: kill <pid>"));
    }
    let pid: u64 = args[0]
        .parse()
        .ok()
        .filter(|&v| v > 0)
        .ok_or_else(|| format!("kill: invalid pid '{}'", args[0]))?;
    sup.kill_child(pid)
        .map_err(|_| format!("kill: refused or failed for pid={pid}"))?;
    jobs.remove_pid(pid);
    let msg = format!("killed pid={pid}\n");
    out.extend_from_slice(msg.as_bytes());
    Ok(())
}

/// Waits for a background child process to exit, reaps it via `supervisor::WAIT_CHILD`,
/// removes it from the job table, and revokes any scoped `RBus` grants for its PID.
pub fn cmd_wait(
    args: &[String],
    jobs: &mut JobTable,
    sup: &mut impl SupervisorClient,
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if args.len() != 1 {
        return Err(String::from("usage: wait <pid>"));
    }
    let pid: u64 = args[0]
        .parse()
        .ok()
        .filter(|&v| v > 0)
        .ok_or_else(|| format!("wait: invalid pid '{}'", args[0]))?;
    let (exit_kind, exit_code) = sup
        .wait_child(pid)
        .map_err(|_| format!("wait: refused or failed for pid={pid}"))?;
    jobs.remove_pid(pid);
    if rbus.available() {
        let _ = rbus.revoke_subject(SubjectId::new(DEFAULT_BOOT_GEN, pid));
    }
    let msg = format!("pid={pid} exited ({})\n", format_exit(exit_kind, exit_code));
    out.extend_from_slice(msg.as_bytes());
    Ok(())
}
