// SPDX-License-Identifier: Apache-2.0
//! Supervisor lifecycle controller for the standalone Ring-3 SSH daemon (`/bin/sshd.elf`, `M88`).
//!
//! Polls `ssh.poll_control` (`service:ssh`) in both headless and desktop loops, spawns
//! `/bin/sshd.elf` with explicit least-privilege `ADR-0002` capability grants, auto-starts
//! `sshd` on boot when persisted `/etc/ssh/sshd.cfg` has `enabled=1`, automatically
//! respawns `sshd` (`Restart=always`) with exponential backoff and a sliding-window cap
//! when `enabled=true`, and handles graceful stop + forced cleanup so `reclaimed=1` holds.
#![forbid(unsafe_code)]

use alloc::{string::String, vec, vec::Vec};

use rustic_sdk::rbus::{ActionMask, ConfirmationPolicy, ResourceScope};

const DEFAULT_SSH_PORT: u16 = 22;

/// Exponential backoff delays (in 100 Hz kernel ticks) on consecutive unexpected exits:
/// `1s -> 2s -> 5s -> 10s`.
const WATCHDOG_BACKOFF_TICKS: [u64; 4] = [100, 200, 500, 1_000];
/// Minimum continuous healthy uptime (`15s` at 100 Hz) required to reset backoff escalation.
const WATCHDOG_HEALTHY_RESET_TICKS: u64 = 1_500;
/// Sliding window duration (`60s` at 100 Hz) for the automatic restart cap.
const WATCHDOG_WINDOW_TICKS: u64 = 6_000;
/// Maximum automatic watchdog respawns allowed within [`WATCHDOG_WINDOW_TICKS`].
const WATCHDOG_MAX_RESTARTS_IN_WINDOW: u32 = 6;

/// Pure `Restart=always` crash-loop watchdog state machine for `/bin/sshd.elf`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SshWatchdogState {
    pub started_tick: u64,
    pub unexpected_exits: u32,
    pub next_restart_tick: u64,
    pub window_start_tick: u64,
    pub restarts_in_window: u32,
}

impl SshWatchdogState {
    /// Returns the backoff delay in ticks for the `unexpected_exits`-th unexpected exit.
    pub(crate) const fn backoff_ticks_for_exits(unexpected_exits: u32) -> u64 {
        if unexpected_exits == 0 {
            return 0;
        }
        let idx = (unexpected_exits - 1) as usize;
        if idx >= WATCHDOG_BACKOFF_TICKS.len() {
            WATCHDOG_BACKOFF_TICKS[WATCHDOG_BACKOFF_TICKS.len() - 1]
        } else {
            WATCHDOG_BACKOFF_TICKS[idx]
        }
    }

    /// Resets crash counters and sliding-window state on explicit manual start or boot autostart.
    pub(crate) fn on_manual_start(&mut self, now: u64) {
        self.started_tick = now;
        self.unexpected_exits = 0;
        self.next_restart_tick = 0;
        self.window_start_tick = 0;
        self.restarts_in_window = 0;
    }

    /// Resets all watchdog state when `sshd` is explicitly stopped or disabled.
    pub(crate) fn on_manual_stop(&mut self) {
        self.started_tick = 0;
        self.unexpected_exits = 0;
        self.next_restart_tick = 0;
        self.window_start_tick = 0;
        self.restarts_in_window = 0;
    }

    /// Resets backoff and exit counters once `sshd` has stayed healthy for `>= 15s`.
    pub(crate) fn on_healthy_tick(&mut self, now: u64) {
        if self.unexpected_exits > 0
            && now.saturating_sub(self.started_tick) >= WATCHDOG_HEALTHY_RESET_TICKS
        {
            self.unexpected_exits = 0;
            self.next_restart_tick = 0;
        }
    }

    /// Records an unexpected exit at `now` and schedules the next exponential backoff deadline.
    pub(crate) fn on_unexpected_exit(&mut self, now: u64) {
        if now.saturating_sub(self.started_tick) >= WATCHDOG_HEALTHY_RESET_TICKS {
            self.unexpected_exits = 0;
        }
        self.unexpected_exits = self.unexpected_exits.saturating_add(1);
        let delay = Self::backoff_ticks_for_exits(self.unexpected_exits);
        self.next_restart_tick = now.saturating_add(delay);
    }

    /// Returns true if the 60s sliding-window automatic restart cap is currently active.
    pub(crate) const fn is_rate_limited(&self, now: u64) -> bool {
        self.restarts_in_window >= WATCHDOG_MAX_RESTARTS_IN_WINDOW
            && now.saturating_sub(self.window_start_tick) < WATCHDOG_WINDOW_TICKS
    }

    /// Returns true when the watchdog is permitted and due to respawn `sshd` at `now`.
    pub(crate) const fn should_restart(&self, now: u64) -> bool {
        !self.is_rate_limited(now) && now >= self.next_restart_tick
    }

    /// Records an automatic watchdog respawn at `now`, advancing the 60s sliding window.
    pub(crate) fn record_restart(&mut self, now: u64) {
        if self.restarts_in_window == 0
            || now.saturating_sub(self.window_start_tick) >= WATCHDOG_WINDOW_TICKS
        {
            self.window_start_tick = now;
            self.restarts_in_window = 1;
        } else {
            self.restarts_in_window = self.restarts_in_window.saturating_add(1);
        }
        self.started_tick = now;
        self.next_restart_tick = 0;
    }
}

/// Live supervisor tracking state for the managed `/bin/sshd.elf` process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SshDaemonState {
    pub pid: Option<u64>,
    pub port: u16,
    pub last_poll_tick: u64,
    pub boot_checked: bool,
    pub watchdog: SshWatchdogState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SshControlDirective {
    None,
    Start(u16),
    Stop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WatchdogDecision {
    NoAction,
    Restart { port: u16 },
    BackoffWait,
    RateLimited,
}

pub(crate) fn parse_ssh_control_action(action: &str) -> SshControlDirective {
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

/// Pure decision function for `Restart=always` `sshd` supervision.
///
/// Only triggers a restart when no explicit Start/Stop directive is pending, `sshd` is not
/// currently running, `enabled == true` in `ssh.poll_control`, and the watchdog backoff and
/// sliding-window limits allow it.
pub(crate) fn decide_watchdog_restart(
    watchdog: &SshWatchdogState,
    directive: SshControlDirective,
    is_running: bool,
    enabled: bool,
    configured_port: u16,
    last_port: u16,
    now: u64,
) -> WatchdogDecision {
    if !matches!(directive, SshControlDirective::None) || is_running || !enabled {
        return WatchdogDecision::NoAction;
    }
    if watchdog.is_rate_limited(now) {
        return WatchdogDecision::RateLimited;
    }
    if !watchdog.should_restart(now) {
        return WatchdogDecision::BackoffWait;
    }
    let port = if configured_port != 0 {
        configured_port
    } else if last_port != 0 {
        last_port
    } else {
        DEFAULT_SSH_PORT
    };
    WatchdogDecision::Restart { port }
}

/// Explicit least-privilege `ADR-0002` capability grants issued to `/bin/sshd.elf`.
pub(crate) fn ssh_daemon_grants() -> Vec<(ResourceScope, ActionMask, ConfirmationPolicy)> {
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
            ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN,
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
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("audio")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("audio_capture")),
            ActionMask::READ | ActionMask::WRITE,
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

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use alloc::{format, string::String, vec, vec::Vec};

    use rustic_sdk::{
        rbus::{CallRequest, DEFAULT_BOOT_GEN, SubjectId, Value},
        runtime,
    };

    use super::super::launchers::spawn_launcher_elf;
    use super::super::{
        LauncherSpec, PendingRBusChild, RBusStack, TrackedJob, VfsStack, kill_and_reap, try_reap,
    };
    use super::{
        DEFAULT_SSH_PORT, SshControlDirective, SshDaemonState, WatchdogDecision,
        decide_watchdog_restart, parse_ssh_control_action, ssh_daemon_grants,
    };

    const SSHD_ELF_PATH: &str = "/bin/sshd.elf";
    const SSH_POLL_MIN_TICKS: u64 = 4;
    const SSH_STOP_GRACE_TICKS: u64 = 60;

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
    fn stop_sshd_daemon(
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
        ssh_state.watchdog.on_manual_stop();
        publish_ssh_runtime(rbus, false, 0, ssh_state.port);
    }

    /// Checks persisted `ssh.status` once on boot (when `vfs` + `rbus` + `net` are up) and
    /// auto-starts `/bin/sshd.elf` if `/etc/ssh/sshd.cfg` has `enabled=1`.
    pub(in super::super) fn maybe_autostart_sshd(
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
        let now = runtime::clock();
        ssh_state.watchdog.on_manual_start(now);
        if start_sshd_daemon(me, vfs, rbus, jobs, pending_rbus, ssh_state, port).is_none() {
            ssh_state.watchdog.on_unexpected_exit(now);
        }
    }

    /// Polls `ssh.poll_control` on `service:ssh` and reconciles live `sshd` process state.
    ///
    /// Invoked inside both the headless shell supervisor loop and the desktop control loop so
    /// `sshd start` / `sshd stop`, Settings toggles, and `Restart=always` crash recovery work
    /// identically across all boot modes.
    pub(in super::super) fn poll_ssh_control(
        me: u64,
        vfs: &mut VfsStack,
        rbus: &mut RBusStack,
        jobs: &mut Vec<TrackedJob>,
        pending_rbus: &[PendingRBusChild],
        ssh_state: &mut SshDaemonState,
    ) {
        let now = runtime::clock();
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
                ssh_state.watchdog.on_unexpected_exit(now);
            } else {
                ssh_state.watchdog.on_healthy_tick(now);
            }
        }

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
        let enabled = resp
            .payload
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let configured_port = resp
            .payload
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .filter(|&p| p != 0)
            .unwrap_or(0);

        let directive = parse_ssh_control_action(action);
        match directive {
            SshControlDirective::Start(port) => {
                ssh_state.watchdog.on_manual_start(now);
                if start_sshd_daemon(me, vfs, rbus, jobs, pending_rbus, ssh_state, port).is_none() {
                    ssh_state.watchdog.on_unexpected_exit(now);
                }
            }
            SshControlDirective::Stop => {
                stop_sshd_daemon(rbus, jobs, ssh_state);
            }
            SshControlDirective::None => {
                if !enabled {
                    if ssh_state.pid.is_none() {
                        ssh_state.watchdog.on_manual_stop();
                    }
                    return;
                }
                if let WatchdogDecision::Restart { port } = decide_watchdog_restart(
                    &ssh_state.watchdog,
                    directive,
                    ssh_state.pid.is_some(),
                    enabled,
                    configured_port,
                    ssh_state.port,
                    now,
                ) {
                    ssh_state.watchdog.record_restart(now);
                    if start_sshd_daemon(me, vfs, rbus, jobs, pending_rbus, ssh_state, port)
                        .is_none()
                    {
                        ssh_state.watchdog.on_unexpected_exit(now);
                    }
                }
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub(super) use guest::{maybe_autostart_sshd, poll_ssh_control};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watchdog_exponential_backoff_progression_1s_2s_5s_10s() {
        let mut wd = SshWatchdogState::default();
        wd.on_manual_start(1_000);

        // 1st unexpected exit -> 100 ticks (1s) backoff.
        wd.on_unexpected_exit(1_050);
        assert_eq!(wd.unexpected_exits, 1);
        assert_eq!(wd.next_restart_tick, 1_150);
        assert!(!wd.should_restart(1_149));
        assert_eq!(
            decide_watchdog_restart(&wd, SshControlDirective::None, false, true, 2222, 22, 1_149),
            WatchdogDecision::BackoffWait
        );
        assert!(wd.should_restart(1_150));
        assert_eq!(
            decide_watchdog_restart(&wd, SshControlDirective::None, false, true, 2222, 22, 1_150),
            WatchdogDecision::Restart { port: 2222 }
        );
        wd.record_restart(1_150);

        // 2nd unexpected exit -> 200 ticks (2s) backoff.
        wd.on_unexpected_exit(1_180);
        assert_eq!(wd.unexpected_exits, 2);
        assert_eq!(wd.next_restart_tick, 1_380);
        assert_eq!(
            decide_watchdog_restart(&wd, SshControlDirective::None, false, true, 0, 2222, 1_379),
            WatchdogDecision::BackoffWait
        );
        assert_eq!(
            decide_watchdog_restart(&wd, SshControlDirective::None, false, true, 0, 2222, 1_380),
            WatchdogDecision::Restart { port: 2222 }
        );
        wd.record_restart(1_380);

        // 3rd unexpected exit -> 500 ticks (5s) backoff.
        wd.on_unexpected_exit(1_400);
        assert_eq!(wd.unexpected_exits, 3);
        assert_eq!(wd.next_restart_tick, 1_900);
        assert!(!wd.should_restart(1_899));
        assert!(wd.should_restart(1_900));
        wd.record_restart(1_900);

        // 4th unexpected exit -> 1000 ticks (10s) backoff (and saturates at 10s thereafter).
        wd.on_unexpected_exit(1_920);
        assert_eq!(wd.unexpected_exits, 4);
        assert_eq!(wd.next_restart_tick, 2_920);
        assert!(!wd.should_restart(2_919));
        assert!(wd.should_restart(2_920));
        wd.record_restart(2_920);

        wd.on_unexpected_exit(2_930);
        assert_eq!(wd.unexpected_exits, 5);
        assert_eq!(wd.next_restart_tick, 3_930);
    }

    #[test]
    fn watchdog_caps_at_six_restarts_per_sixty_seconds_and_recovers_after_window() {
        let mut wd = SshWatchdogState::default();
        wd.on_manual_start(100);

        let mut now = 100u64;
        for i in 1..=6u32 {
            now += 10;
            wd.on_unexpected_exit(now);
            now = wd.next_restart_tick;
            assert_eq!(
                decide_watchdog_restart(&wd, SshControlDirective::None, false, true, 22, 0, now),
                WatchdogDecision::Restart { port: 22 },
                "restart #{i} should be permitted"
            );
            wd.record_restart(now);
            assert_eq!(wd.restarts_in_window, i);
        }
        let first_window_start = wd.window_start_tick;
        assert_eq!(first_window_start, 210);

        // 7th crash inside the 6,000-tick window must be rate-limited even after backoff elapses.
        now += 10;
        wd.on_unexpected_exit(now);
        let after_backoff = wd.next_restart_tick;
        assert!(after_backoff < first_window_start + WATCHDOG_WINDOW_TICKS);
        assert!(!wd.should_restart(after_backoff));
        assert_eq!(
            decide_watchdog_restart(
                &wd,
                SshControlDirective::None,
                false,
                true,
                22,
                0,
                after_backoff
            ),
            WatchdogDecision::RateLimited
        );

        // Still blocked 1 tick before the 60s window expires.
        let before_expiry = first_window_start + WATCHDOG_WINDOW_TICKS - 1;
        assert_eq!(
            decide_watchdog_restart(
                &wd,
                SshControlDirective::None,
                false,
                true,
                22,
                0,
                before_expiry
            ),
            WatchdogDecision::RateLimited
        );

        // Once 6,000 ticks have elapsed since window_start_tick, restarts resume and open a new window.
        let at_expiry = first_window_start + WATCHDOG_WINDOW_TICKS;
        assert_eq!(
            decide_watchdog_restart(&wd, SshControlDirective::None, false, true, 0, 0, at_expiry),
            WatchdogDecision::Restart {
                port: DEFAULT_SSH_PORT
            }
        );
        wd.record_restart(at_expiry);
        assert_eq!(wd.window_start_tick, at_expiry);
        assert_eq!(wd.restarts_in_window, 1);
    }

    #[test]
    fn watchdog_resets_backoff_after_fifteen_seconds_healthy_uptime() {
        let mut wd = SshWatchdogState::default();
        wd.on_manual_start(500);

        // Escalate through 3 fast crashes -> backoff reaches 500 ticks (5s).
        wd.on_unexpected_exit(520);
        wd.record_restart(620);
        wd.on_unexpected_exit(640);
        wd.record_restart(840);
        wd.on_unexpected_exit(860);
        assert_eq!(wd.unexpected_exits, 3);
        assert_eq!(wd.next_restart_tick, 1_360);
        wd.record_restart(1_360);

        // Healthy for 1,499 ticks -> not yet reset.
        wd.on_healthy_tick(1_360 + WATCHDOG_HEALTHY_RESET_TICKS - 1);
        assert_eq!(wd.unexpected_exits, 3);

        // Healthy for 1,500 ticks (15s) -> exit counter & backoff reset cleanly.
        wd.on_healthy_tick(1_360 + WATCHDOG_HEALTHY_RESET_TICKS);
        assert_eq!(wd.unexpected_exits, 0);
        assert_eq!(wd.next_restart_tick, 0);

        // Subsequent crash starts fresh at 100 ticks (1s) instead of 1,000 ticks (10s).
        let later = 1_360 + WATCHDOG_HEALTHY_RESET_TICKS + 50;
        wd.on_unexpected_exit(later);
        assert_eq!(wd.unexpected_exits, 1);
        assert_eq!(wd.next_restart_tick, later + 100);
    }

    #[test]
    fn watchdog_never_restarts_when_disabled_stopped_or_running() {
        let mut wd = SshWatchdogState::default();
        wd.on_manual_start(100);
        wd.on_unexpected_exit(120);

        // Disabled (`enabled == false`) -> never restarts even after backoff elapses.
        assert_eq!(
            decide_watchdog_restart(&wd, SshControlDirective::None, false, false, 22, 22, 1_000),
            WatchdogDecision::NoAction
        );

        // Explicit Stop directive -> never restarts, and manual stop clears all backoff/window state.
        assert_eq!(
            decide_watchdog_restart(&wd, SshControlDirective::Stop, false, true, 22, 22, 1_000),
            WatchdogDecision::NoAction
        );
        wd.record_restart(220);
        wd.on_manual_stop();
        assert_eq!(wd, SshWatchdogState::default());

        // Explicit Start directive -> handled directly, not by watchdog.
        assert_eq!(
            decide_watchdog_restart(
                &wd,
                SshControlDirective::Start(2222),
                false,
                true,
                2222,
                22,
                1_000
            ),
            WatchdogDecision::NoAction
        );

        // Already running -> never respawns.
        let mut daemon_state = SshDaemonState {
            pid: Some(42),
            port: 2222,
            last_poll_tick: 500,
            boot_checked: true,
            watchdog: wd,
        };
        assert_eq!(
            decide_watchdog_restart(
                &daemon_state.watchdog,
                SshControlDirective::None,
                daemon_state.pid.is_some(),
                true,
                22,
                daemon_state.port,
                1_000
            ),
            WatchdogDecision::NoAction
        );
        daemon_state.pid = None;
        assert_eq!(
            decide_watchdog_restart(
                &daemon_state.watchdog,
                SshControlDirective::None,
                daemon_state.pid.is_some(),
                true,
                0,
                daemon_state.port,
                1_000
            ),
            WatchdogDecision::Restart { port: 2222 }
        );
        assert!(daemon_state.boot_checked && daemon_state.last_poll_tick == 500);

        // Action parser sanity.
        assert_eq!(parse_ssh_control_action(""), SshControlDirective::None);
        assert_eq!(
            parse_ssh_control_action("start"),
            SshControlDirective::Start(22)
        );
        assert_eq!(
            parse_ssh_control_action("start:2222"),
            SshControlDirective::Start(2222)
        );
        assert_eq!(parse_ssh_control_action("stop"), SshControlDirective::Stop);
    }

    #[test]
    fn ssh_daemon_grants_include_read_only_ui_service() {
        let grants = ssh_daemon_grants();
        assert!(grants.iter().any(|(scope, mask, confirm)| {
            *scope == ResourceScope::Service(String::from("ui"))
                && *mask == ActionMask::READ
                && *confirm == ConfirmationPolicy::None
        }));
    }
}
