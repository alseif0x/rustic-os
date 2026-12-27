// SPDX-License-Identifier: Apache-2.0
//! Supervisor isolated mission run runner (`run.poll_spawn` -> zero-race
//! `ChildBinding::RunWorker` -> `abi::START` -> non-blocking reap / timeout / kill -> `run.complete`).
//!
//! Spawns isolated `js` (`/apps/qjs.elf`), `wasm` (`/bin/wasm-run.elf`), and approved native `elf`
//! workers with ZERO console grant, `admin_rbus = false`, and ONLY `Workspace(mission_scope)`
//! (`READ | WRITE | CREATE | DELETE`) + `Service("run")` (`WRITE`).

use alloc::{format, string::String, vec, vec::Vec};

use rustic_sdk::{
    abi::{runtime as abi, supervisor},
    rbus::{
        ActionMask, CallRequest, ConfirmationPolicy, DEFAULT_BOOT_GEN, ResourceScope, SubjectId,
        Value,
    },
    runtime,
};

use super::child_binding::ChildBinding;
use super::launchers::spawn_bound_launcher_elf;
use super::{LauncherSpec, PendingRBusChild, RBusStack, TrackedJob, VfsStack, kill_and_reap};

const QJS_ELF_PATH: &str = "/apps/qjs.elf";
const WASM_RUNNER_PATH: &str = "/bin/wasm-run.elf";
const MAX_ACTIVE_RUNS: usize = 4;
const RUN_TICKS_PER_SEC: u64 = 100;

struct ActiveRun {
    run_id: u64,
    pid: u64,
    deadline_tick: u64,
}

/// Bounded supervisor-side table tracking up to 4 active isolated mission run workers
/// separately from desktop `jobs` so runs never crowd `MAX_JOBS` and exit codes are never
/// lost to `reap_launcher_jobs`.
#[derive(Default)]
pub(crate) struct RunSupervisorState {
    active: Vec<ActiveRun>,
}

impl RunSupervisorState {
    pub(super) fn has_active(&self) -> bool {
        !self.active.is_empty()
    }

    pub(super) fn shutdown_all(&mut self) {
        for run in self.active.drain(..) {
            kill_and_reap(run.pid);
        }
    }
}

/// Drives one supervisor tick of isolated mission run management:
/// 1. Non-blockingly reaps exited workers and reports exact `exit_kind` + `exit_code`.
/// 2. Enforces execution timeouts (`runtime::clock() >= deadline_tick`).
/// 3. Drains `run.poll_kills` (cancel, output flood, session stop, broker timeout).
/// 4. Drains `run.poll_spawn` and spawns least-privilege isolated workers.
pub(super) fn poll_agent_runs(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    pending_rbus: &[PendingRBusChild],
    state: &mut RunSupervisorState,
) {
    // 1. Reap exited runs non-blockingly and preserve exact exit_kind / exit_code.
    let mut idx = 0usize;
    while idx < state.active.len() {
        let pid = state.active[idx].pid;
        let run_id = state.active[idx].run_id;
        match runtime::control([abi::REAP, pid, 0, 0, 0, 0, 0, 0]) {
            Ok(words) => {
                let exit_kind = words[0];
                let exit_code = words[1];
                let (target_state, detail) = if exit_kind == supervisor::EXIT_CODE && exit_code == 0
                {
                    ("completed", "")
                } else if exit_kind == supervisor::EXIT_CODE {
                    ("failed", "non_zero_exit")
                } else {
                    ("killed", "fault_or_killed")
                };
                let _ = rbus
                    .client
                    .revoke_subject(SubjectId::new(DEFAULT_BOOT_GEN, pid));
                complete_run(
                    rbus,
                    run_id,
                    target_state,
                    Some(exit_kind),
                    Some(exit_code),
                    detail,
                );
                state.active.swap_remove(idx);
            }
            Err(abi::Error::NotFound) => {
                let _ = rbus
                    .client
                    .revoke_subject(SubjectId::new(DEFAULT_BOOT_GEN, pid));
                complete_run(
                    rbus,
                    run_id,
                    "killed",
                    Some(supervisor::EXIT_KILLED),
                    Some(0),
                    "process_gone",
                );
                state.active.swap_remove(idx);
            }
            Err(_) => {
                idx += 1;
            }
        }
    }

    // 2. Enforce run timeouts locally against kernel monotonic clock.
    let now = runtime::clock();
    let mut idx = 0usize;
    while idx < state.active.len() {
        if now >= state.active[idx].deadline_tick {
            let run = state.active.swap_remove(idx);
            kill_and_reap(run.pid);
            let _ = rbus
                .client
                .revoke_subject(SubjectId::new(DEFAULT_BOOT_GEN, run.pid));
            complete_run(
                rbus,
                run.run_id,
                "timed_out",
                Some(supervisor::EXIT_KILLED),
                Some(0),
                "timeout_exceeded",
            );
        } else {
            idx += 1;
        }
    }

    // 3. Drain broker kill directives (cancel, output flood, session stop, broker timeout).
    drain_pending_kills(rbus, state);

    // 4. Drain broker spawn queue up to global concurrency cap.
    drain_pending_spawns(me, vfs, rbus, pending_rbus, state);
}

fn drain_pending_kills(rbus: &mut RBusStack, state: &mut RunSupervisorState) {
    let Ok(resp) = rbus.client.call(&CallRequest {
        service: String::from("run"),
        action: String::from("poll_kills"),
        resource: String::from("service:run"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }) else {
        return;
    };
    if resp.status.is_err() {
        return;
    }
    let Some(Value::List(kills)) = resp.payload.get("kills") else {
        return;
    };
    for item in kills {
        let run_id = item.get("run_id").and_then(Value::as_u64).unwrap_or(0);
        if run_id == 0 {
            continue;
        }
        let broker_pid = item.get("pid").and_then(Value::as_u64).unwrap_or(0);
        let reason = item
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("killed");
        let target_state = item
            .get("target_state")
            .and_then(Value::as_str)
            .unwrap_or("killed");

        let tracked_pid = if let Some(pos) = state.active.iter().position(|r| r.run_id == run_id) {
            state.active.swap_remove(pos).pid
        } else {
            broker_pid
        };
        if tracked_pid > 0 {
            kill_and_reap(tracked_pid);
            let _ = rbus
                .client
                .revoke_subject(SubjectId::new(DEFAULT_BOOT_GEN, tracked_pid));
        }
        complete_run(
            rbus,
            run_id,
            target_state,
            Some(supervisor::EXIT_KILLED),
            Some(0),
            reason,
        );
    }
}

fn drain_pending_spawns(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    pending_rbus: &[PendingRBusChild],
    state: &mut RunSupervisorState,
) {
    for _ in 0..MAX_ACTIVE_RUNS {
        if state.active.len() >= MAX_ACTIVE_RUNS {
            break;
        }
        let Ok(resp) = rbus.client.call(&CallRequest {
            service: String::from("run"),
            action: String::from("poll_spawn"),
            resource: String::from("service:run"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        }) else {
            break;
        };
        if resp.status.is_err() {
            break;
        }
        let run_id = resp
            .payload
            .get("run_id")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if run_id == 0 {
            break;
        }
        let branch_id = resp
            .payload
            .get("branch_id")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let mission_scope = resp
            .payload
            .get("mission_scope")
            .and_then(Value::as_str)
            .unwrap_or("");
        let kind = resp
            .payload
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("");
        let entry = resp
            .payload
            .get("entry")
            .and_then(Value::as_str)
            .unwrap_or("");
        let timeout_s = resp
            .payload
            .get("timeout_s")
            .and_then(Value::as_u64)
            .unwrap_or(30)
            .clamp(1, 120);
        let run_args: Vec<&str> = match resp.payload.get("args") {
            Some(Value::List(items)) => items.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };

        let (elf_load_path, cmd_args, missing_detail) = match kind {
            "js" => (
                String::from(QJS_ELF_PATH),
                build_qjs_args(entry, &run_args),
                "qjs_not_installed",
            ),
            "wasm" => (
                String::from(WASM_RUNNER_PATH),
                build_wasm_args(entry, mission_scope, &run_args),
                "wasm_runner_not_installed",
            ),
            "elf" => (
                resolve_elf_load_path(branch_id, mission_scope, entry),
                build_elf_args(entry, &run_args),
                "elf_not_found",
            ),
            _ => {
                complete_run(
                    rbus,
                    run_id,
                    "failed",
                    Some(supervisor::EXIT_CODE),
                    Some(1),
                    "unsupported_run_kind",
                );
                continue;
            }
        };

        if vfs.client.stat(&elf_load_path).is_err() {
            complete_run(
                rbus,
                run_id,
                "failed",
                Some(supervisor::EXIT_CODE),
                Some(127),
                missing_detail,
            );
            continue;
        }

        let Ok(ws_scope) = ResourceScope::workspace(mission_scope) else {
            complete_run(
                rbus,
                run_id,
                "failed",
                Some(supervisor::EXIT_CODE),
                Some(1),
                "invalid_mission_scope",
            );
            continue;
        };
        let grants = [
            (
                ws_scope,
                ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
                ConfirmationPolicy::None,
            ),
            (
                ResourceScope::Service(String::from("run")),
                ActionMask::WRITE,
                ConfirmationPolicy::None,
            ),
        ];

        // Spawn into a scratch job list so run workers stay owned by `RunSupervisorState`,
        // never get auto-reaped by `reap_launcher_jobs`, and never crowd desktop `MAX_JOBS`.
        let mut scratch_jobs: Vec<TrackedJob> = Vec::new();
        if let Some(pid) = spawn_bound_launcher_elf(
            me,
            vfs,
            rbus,
            &mut scratch_jobs,
            pending_rbus,
            LauncherSpec {
                elf_path: &elf_load_path,
                args: &cmd_args,
                grants: &grants,
                admin_rbus: false,
                expires_tick: None,
            },
            Some(ChildBinding::RunWorker { run_id }),
        ) {
            let deadline_tick =
                runtime::clock().saturating_add(timeout_s.saturating_mul(RUN_TICKS_PER_SEC));
            state.active.push(ActiveRun {
                run_id,
                pid,
                deadline_tick,
            });
        } else {
            complete_run(
                rbus,
                run_id,
                "failed",
                Some(supervisor::EXIT_CODE),
                Some(1),
                "worker_spawn_failed",
            );
        }
    }
}

fn complete_run(
    rbus: &mut RBusStack,
    run_id: u64,
    state: &str,
    exit_kind: Option<u64>,
    exit_code: Option<u64>,
    detail: &str,
) {
    let mut args = vec![
        (String::from("run_id"), Value::U64(run_id)),
        (String::from("state"), Value::Str(String::from(state))),
    ];
    if let Some(kind) = exit_kind {
        args.push((String::from("exit_kind"), Value::U64(kind)));
    }
    if let Some(code) = exit_code {
        args.push((String::from("exit_code"), Value::U64(code)));
    }
    if !detail.is_empty() {
        args.push((String::from("detail"), Value::Str(String::from(detail))));
    }
    let _ = rbus.client.call(&CallRequest {
        service: String::from("run"),
        action: String::from("complete"),
        resource: String::from("service:run"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    });
}

fn push_quoted_arg(buf: &mut String, tok: &str) {
    if !buf.is_empty() {
        buf.push(' ');
    }
    let needs_quote = tok.is_empty()
        || tok
            .chars()
            .any(|c| c.is_ascii_whitespace() || c == '"' || c == '\'' || c == '\\');
    if !needs_quote {
        buf.push_str(tok);
        return;
    }
    buf.push('"');
    for ch in tok.chars() {
        if ch == '"' || ch == '\\' {
            buf.push('\\');
        }
        buf.push(ch);
    }
    buf.push('"');
}

fn build_qjs_args(entry: &str, extra_args: &[&str]) -> String {
    let mut out = String::from("qjs");
    push_quoted_arg(&mut out, entry);
    for tok in extra_args {
        push_quoted_arg(&mut out, tok);
    }
    out
}

fn build_wasm_args(entry: &str, mission_scope: &str, extra_args: &[&str]) -> String {
    let mut out = format!("module={entry} scope={mission_scope} write=1 ui=0 audio=0");
    for tok in extra_args {
        out.push_str(" arg=");
        out.push_str(tok);
    }
    out
}

fn build_elf_args(entry: &str, extra_args: &[&str]) -> String {
    let mut out = String::new();
    push_quoted_arg(&mut out, entry);
    for tok in extra_args {
        push_quoted_arg(&mut out, tok);
    }
    out
}

/// Resolves the VFS path from which supervisor loads a native `elf` binary:
/// if `entry` lies inside `mission_scope`, load from `/missions/<branch_id>/...` so branch-local
/// builds execute without touching live files; otherwise load the approved installed binary path.
fn resolve_elf_load_path(branch_id: u64, mission_scope: &str, entry: &str) -> String {
    if branch_id == 0 || mission_scope.is_empty() {
        return String::from(entry);
    }
    let in_scope = if mission_scope == "/" {
        entry.starts_with('/')
    } else {
        entry == mission_scope
            || entry
                .strip_prefix(mission_scope)
                .is_some_and(|rest| rest.starts_with('/'))
    };
    if !in_scope {
        return String::from(entry);
    }
    let tail = if mission_scope == "/" {
        entry.trim_start_matches('/')
    } else if entry == mission_scope {
        ""
    } else {
        entry[mission_scope.len()..].trim_start_matches('/')
    };
    if tail.is_empty() {
        format!("/missions/{branch_id}")
    } else {
        format!("/missions/{branch_id}/{tail}")
    }
}
