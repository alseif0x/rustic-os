// SPDX-License-Identifier: Apache-2.0
//! Supervisor lifecycle controller for the standalone Ring-3 SSH daemon (`/bin/sshd.elf`, `M88`).
//!
//! Polls `ssh.poll_control` (`service:ssh`) in both headless and desktop loops, spawns
//! `/bin/sshd.elf` with explicit least-privilege `ADR-0002` capability grants, auto-starts
//! `sshd` on boot when persisted `/etc/ssh/sshd.cfg` has `enabled=1`, and handles graceful
//! stop + forced cleanup so `reclaimed=1` holds on shutdown.
#![forbid(unsafe_code)]

use alloc::{format, string::String, vec, vec::Vec};

use rustic_sdk::{
    rbus::{
        ActionMask, CallRequest, ConfirmationPolicy, DEFAULT_BOOT_GEN, ResourceScope, SubjectId,
        Value,
    },
    runtime,
};

use super::launchers::spawn_launcher_elf;
use super::{
    LauncherSpec, PendingRBusChild, RBusStack, TrackedJob, VfsStack, kill_and_reap, try_reap,
};

const SSHD_ELF_PATH: &str = "/bin/sshd.elf";
const DEFAULT_SSH_PORT: u16 = 22;
const SSH_POLL_MIN_TICKS: u64 = 4;
const SSH_STOP_GRACE_TICKS: u64 = 60;

/// Live supervisor tracking state for the managed `/bin/sshd.elf` process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SshDaemonState {
    pub pid: Option<u64>,
    pub port: u16,
    pub last_poll_tick: u64,
    pub boot_checked: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SshControlDirective {
    None,
    Start(u16),
    Stop,
}

fn parse_ssh_control_action(action: &str) -> SshControlDirective {
    let trimmed = action.trim();
    if trimmed.is_empty() {
        return SshControlDirective::None;
    }
    if trimmed == "stop" {
        return SshControlDirective::Stop;
    }
    if trimmed == "start" {
        return SshControlDirective::Start(DEFAULT_SSH_PORT);
    }
    if let Some(port_raw) = trimmed.strip_prefix("start:")
        && let Ok(port) = port_raw.trim().parse::<u16>()
        && port != 0
    {
        return SshControlDirective::Start(port);
    }
    SshControlDirective::None
}

/// Explicit least-privilege `ADR-0002` capability grants issued to `/bin/sshd.elf`.
fn ssh_daemon_grants() -> Vec<(ResourceScope, ActionMask, ConfirmationPolicy)> {
    vec![
        (
            ResourceScope::Service(String::from("net_listen")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("ssh")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("sys")),
            ActionMask::READ | ActionMask::ADMIN,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("net")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("pkg")),
            ActionMask::READ | ActionMask::ADMIN | ActionMask::ROLLBACK,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("ai")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("audit")),
            ActionMask::READ | ActionMask::AUDIT_READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("session")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/work")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/tmp")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/etc/ssh")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
            ConfirmationPolicy::None,
        ),
    ]
}

fn publish_ssh_runtime(rbus: &mut RBusStack, running: bool, pid: u64, port: u16) {
    let mut args = vec![
        (String::from("running"), Value::Bool(running)),
        (String::from("pid"), Value::U64(pid)),
    ];
    if port != 0 {
        args.push((String::from("port"), Value::U64(u64::from(port))));
    }
    if !running {
        args.push((String::from("active_sessions"), Value::U64(0)));
    }
    let _ = rbus.client.call(&CallRequest {
        service: String::from("ssh"),
        action: String::from("set_runtime"),
        resource: String::from("service:ssh"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    });
}

fn unlisten_port(rbus: &mut RBusStack, port: u16) {
    if port == 0 {
        return;
    }
    let _ = rbus.client.call(&CallRequest {
        service: String::from("net"),
        action: String::from("tcp_unlisten"),
        resource: String::from("service:net_listen"),
        args: vec![(String::from("port"), Value::U64(u64::from(port)))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    });
}

fn kill_tracked_sshd(
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    ssh_state: &mut SshDaemonState,
) {
    if let Some(old_pid) = ssh_state.pid.take() {
        kill_and_reap(old_pid);
        jobs.retain(|j| j.pid != old_pid);
        let _ = rbus
            .client
            .revoke_subject(SubjectId::new(DEFAULT_BOOT_GEN, old_pid));
        unlisten_port(rbus, ssh_state.port);
    }
}

fn start_sshd_daemon(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    ssh_state: &mut SshDaemonState,
    port: u16,
) -> Option<u64> {
    kill_tracked_sshd(rbus, jobs, ssh_state);

    // Ensure `/etc/ssh` exists so unprivileged `sshd` can persist its Ed25519 host key.
    let _ = vfs.client.mkdir("/etc");
    let _ = vfs.client.mkdir("/etc/ssh");

    if vfs.client.stat(SSHD_ELF_PATH).is_err() {
        publish_ssh_runtime(rbus, false, 0, port);
        return None;
    }

    let args = format!("port={port}");
    let grants = ssh_daemon_grants();
    let spawned = spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: SSHD_ELF_PATH,
            args: &args,
            grants: &grants,
            admin_rbus: false,
            expires_tick: None,
        },
    );

    if let Some(pid) = spawned {
        ssh_state.pid = Some(pid);
        ssh_state.port = port;
        publish_ssh_runtime(rbus, true, pid, port);
    } else {
        publish_ssh_runtime(rbus, false, 0, port);
    }
    spawned
}

/// Gracefully waits briefly for `sshd` to self-exit after `ssh.disable`, then forces
/// cleanup, revokes grants, frees the TCP listener port, and publishes `running=false`.
pub(super) fn stop_sshd_daemon(
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    ssh_state: &mut SshDaemonState,
) {
    if let Some(pid) = ssh_state.pid.take() {
        let deadline = runtime::clock().saturating_add(SSH_STOP_GRACE_TICKS);
        let mut exited = false;
        while runtime::clock() < deadline {
            if try_reap(pid) {
                exited = true;
                break;
            }
            let _ = runtime::clock();
        }
        if !exited {
            kill_and_reap(pid);
        }
        jobs.retain(|j| j.pid != pid);
        let _ = rbus
            .client
            .revoke_subject(SubjectId::new(DEFAULT_BOOT_GEN, pid));
        unlisten_port(rbus, ssh_state.port);
    }
    publish_ssh_runtime(rbus, false, 0, ssh_state.port);
}

/// Checks persisted `ssh.status` once on boot (when `vfs` + `rbus` + `net` are up) and
/// auto-starts `/bin/sshd.elf` if `/etc/ssh/sshd.cfg` has `enabled=1`.
pub(super) fn maybe_autostart_sshd(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    ssh_state: &mut SshDaemonState,
) {
    ssh_state.boot_checked = true;
    if ssh_state.pid.is_some() {
        return;
    }
    let Ok(resp) = rbus.client.call(&CallRequest {
        service: String::from("ssh"),
        action: String::from("status"),
        resource: String::from("service:ssh"),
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
    if resp.payload.get("enabled").and_then(Value::as_bool) != Some(true) {
        return;
    }
    let port = resp
        .payload
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p != 0)
        .unwrap_or(DEFAULT_SSH_PORT);
    let _ = start_sshd_daemon(me, vfs, rbus, jobs, pending_rbus, ssh_state, port);
}

/// Polls `ssh.poll_control` on `service:ssh` and reconciles live `sshd` process state.
///
/// Invoked inside both the headless shell supervisor loop and the desktop control loop so
/// `sshd start` / `sshd stop` and Settings toggles work identically across all boot modes.
pub(super) fn poll_ssh_control(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    ssh_state: &mut SshDaemonState,
) {
    if let Some(pid) = ssh_state.pid {
        let tracked = jobs.iter().any(|j| j.pid == pid);
        if !tracked || try_reap(pid) {
            ssh_state.pid = None;
            jobs.retain(|j| j.pid != pid);
            let _ = rbus
                .client
                .revoke_subject(SubjectId::new(DEFAULT_BOOT_GEN, pid));
            unlisten_port(rbus, ssh_state.port);
            publish_ssh_runtime(rbus, false, 0, ssh_state.port);
        }
    }

    let now = runtime::clock();
    if ssh_state.last_poll_tick != 0
        && now.saturating_sub(ssh_state.last_poll_tick) < SSH_POLL_MIN_TICKS
    {
        return;
    }
    ssh_state.last_poll_tick = now;

    let Ok(resp) = rbus.client.call(&CallRequest {
        service: String::from("ssh"),
        action: String::from("poll_control"),
        resource: String::from("service:ssh"),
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
    let Some(action) = resp.payload.get("action").and_then(Value::as_str) else {
        return;
    };

    match parse_ssh_control_action(action) {
        SshControlDirective::Start(port) => {
            let _ = start_sshd_daemon(me, vfs, rbus, jobs, pending_rbus, ssh_state, port);
        }
        SshControlDirective::Stop => {
            stop_sshd_daemon(rbus, jobs, ssh_state);
        }
        SshControlDirective::None => {}
    }
}
