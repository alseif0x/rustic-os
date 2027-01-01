// SPDX-License-Identifier: Apache-2.0
//! Authoritative desktop application single-instance lifecycle, window focus-reuse,
//! and startup double-click debounce policy for `supervisor`.

use alloc::string::String;
use alloc::vec::Vec;

/// Startup debounce window in kernel ticks (100 Hz -> 300 ticks = 3.0 s) preventing
/// double-clicks from spawning duplicate processes before an app opens its window.
pub const LAUNCH_DEBOUNCE_TICKS: u64 = 300;
/// Maximum tracked recent launch entries retained in `DesktopSessionState`.
pub const MAX_RECENT_LAUNCHES: usize = 16;

/// Canonical single-instance launch descriptor for a desktop application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppSpec {
    pub canonical_id: &'static str,
    pub job_names: &'static [&'static str],
    pub title_keywords: &'static [&'static str],
    pub single_instance: bool,
    /// True when the app may run inside a shared host/VM (`app-vm-srv`) without a dedicated
    /// per-window `TrackedJob`, so recent-launch debouncing applies even without a job match.
    pub async_vm_backed: bool,
}

/// Lightweight snapshot of an open compositor window returned by `ui.windows`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenWindowSnapshot {
    pub id: u64,
    pub owner_pid: u64,
    pub title: String,
}

/// Timeout in kernel ticks (100 Hz -> 1500 ticks = 15.0 s) after which an unstarted
/// `PendingRBusChild` entry is considered abandoned and reaped to prevent slot leaks.
pub const PENDING_RBUS_TIMEOUT_TICKS: u64 = 1_500;

/// Descriptor of a tracked job for pure logout/teardown policy evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobTeardownSpec {
    pub pid: u64,
    pub auto_reap: bool,
    pub name: String,
}

/// Decision made before spawning a desktop app process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LaunchDecision {
    /// Proceed with spawning the app, recording `canonical_id` if present.
    AllowSpawn { canonical_id: Option<&'static str> },
    /// An instance window is already open; focus/raise it instead of spawning a duplicate.
    ActivateWindow(u64),
    /// An instance is already starting up (live job within grace window or recent VM launch);
    /// suppress duplicate.
    DebounceExisting,
    /// One or more live jobs for this app still have 0 open windows after exceeding
    /// `LAUNCH_DEBOUNCE_TICKS`; kill/reap them and launch a fresh instance.
    ReclaimAndLaunch {
        canonical_id: Option<&'static str>,
        stale_pids: Vec<u64>,
    },
}

const APP_SPECS: &[AppSpec] = &[
    AppSpec {
        canonical_id: "settings",
        job_names: &["settings"],
        title_keywords: &["settings"],
        single_instance: true,
        async_vm_backed: false,
    },
    AppSpec {
        canonical_id: "terminal",
        job_names: &["desktop-term"],
        title_keywords: &["terminal"],
        single_instance: true,
        async_vm_backed: false,
    },
    AppSpec {
        canonical_id: "new_terminal",
        job_names: &[],
        title_keywords: &[],
        single_instance: false,
        async_vm_backed: false,
    },
    AppSpec {
        canonical_id: "browser",
        job_names: &["browser", "browser-tab"],
        title_keywords: &["rusticbrowser", "browser"],
        single_instance: true,
        async_vm_backed: false,
    },
    AppSpec {
        canonical_id: "firefox",
        job_names: &["firefox"],
        title_keywords: &["firefox"],
        single_instance: true,
        async_vm_backed: true,
    },
    AppSpec {
        canonical_id: "files",
        job_names: &["files"],
        title_keywords: &["files"],
        single_instance: true,
        async_vm_backed: false,
    },
    AppSpec {
        canonical_id: "notes",
        job_names: &["editor-gui"],
        title_keywords: &["editor", "notes"],
        single_instance: true,
        async_vm_backed: false,
    },
    AppSpec {
        canonical_id: "store",
        job_names: &["store"],
        title_keywords: &["store"],
        single_instance: true,
        async_vm_backed: false,
    },
    AppSpec {
        canonical_id: "guard",
        job_names: &["approvals"],
        title_keywords: &["agent", "approval", "guard", "shield"],
        single_instance: true,
        async_vm_backed: false,
    },
    AppSpec {
        canonical_id: "launcher",
        job_names: &["launcher"],
        title_keywords: &["spotlight", "launcher"],
        single_instance: true,
        async_vm_backed: false,
    },
    AppSpec {
        canonical_id: "sysmon",
        job_names: &["sysmon"],
        title_keywords: &["system monitor", "sysmon"],
        single_instance: true,
        async_vm_backed: false,
    },
    AppSpec {
        canonical_id: "hwdiag",
        job_names: &["hwdiag"],
        title_keywords: &["hardware", "hwdiag"],
        single_instance: true,
        async_vm_backed: false,
    },
    AppSpec {
        canonical_id: "inspector",
        job_names: &["rbus-inspector"],
        title_keywords: &["inspector"],
        single_instance: true,
        async_vm_backed: false,
    },
    AppSpec {
        canonical_id: "install-gui",
        job_names: &["install-gui"],
        title_keywords: &["install"],
        single_instance: true,
        async_vm_backed: false,
    },
    AppSpec {
        canonical_id: "demo3d",
        job_names: &["demo3d"],
        title_keywords: &["3d", "demo"],
        single_instance: true,
        async_vm_backed: false,
    },
    AppSpec {
        canonical_id: "ai",
        job_names: &["assistant-gui", "ai-chat"],
        title_keywords: &["copilot", "assistant"],
        single_instance: true,
        async_vm_backed: false,
    },
];

/// Resolves a desktop app launch alias (from Dock, Spotlight, Tray, or `sys.launch_app`)
/// to its canonical [`AppSpec`].
pub fn lookup_app_spec(app: &str) -> Option<&'static AppSpec> {
    let canonical = match app.trim() {
        "settings" => "settings",
        s if s.starts_with("settings:") => "settings",
        "terminal" => "terminal",
        "new_terminal" => "new_terminal",
        "browser" | "browser-fallback" => "browser",
        s if s.starts_with("browser:") => "browser",
        "firefox" => "firefox",
        s if s.starts_with("firefox:") => "firefox",
        "files" => "files",
        s if s.starts_with("files:") => "files",
        "notes" | "editor" => "notes",
        "store" => "store",
        "guard" | "approvals" | "agents" | "shield" => "guard",
        "launcher" | "apps" | "spotlight" => "launcher",
        "sysmon" => "sysmon",
        "hwdiag" => "hwdiag",
        "inspector" => "inspector",
        "install-gui" => "install-gui",
        "demo3d" => "demo3d",
        "ai" | "copilot" => "ai",
        _ => return None,
    };
    APP_SPECS.iter().find(|s| s.canonical_id == canonical)
}

/// Returns the Settings sidebar tab node ID when launching `"settings:<tab>"`
/// so an already-open Settings window switches directly to the requested tab.
pub fn settings_tab_node_id(app: &str) -> Option<u64> {
    let tab = app.trim().strip_prefix("settings:")?.trim();
    match tab {
        "appearance" => Some(110),
        "general" => Some(24),
        "users" => Some(25),
        "network" | "net" => Some(35),
        "wifi" | "wi-fi" => Some(70),
        "bluetooth" | "bt" => Some(220),
        "hardware" | "hw" => Some(130),
        "compat" => Some(150),
        _ => None,
    }
}

/// Extracts an explicit `/...` target path from `"files:<path>"` launch strings.
pub fn launch_open_path(app: &str) -> Option<&str> {
    let raw = app.trim().strip_prefix("files:")?.trim();
    if raw.starts_with('/') && !raw.contains("..") {
        Some(raw)
    } else {
        None
    }
}

/// Computes an optional follow-up `ui.action(wid, node_id, action, arg)` to deliver
/// immediately after activating an already-open window for `app` / `open_path`.
pub fn existing_window_handoff<'a>(
    app: &'a str,
    open_path: Option<&'a str>,
) -> Option<(u64, &'static str, &'a str)> {
    if let Some(node_id) = settings_tab_node_id(app) {
        return Some((node_id, "click", ""));
    }
    let path = open_path
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .or_else(|| launch_open_path(app))?;
    Some((0, "open_path", path))
}

/// Maps an exited `TrackedJob.name` back to its canonical app ID for debounce cleanup.
pub fn canonical_id_for_job_name(job_name: &str) -> Option<&'static str> {
    let trimmed = job_name.trim().trim_end_matches(".elf");
    APP_SPECS
        .iter()
        .find(|s| s.job_names.contains(&trimmed))
        .map(|s| s.canonical_id)
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

fn title_matches_spec(title: &str, spec: &AppSpec) -> bool {
    spec.title_keywords
        .iter()
        .any(|kw| contains_ascii_ci(title, kw))
}

/// Decides whether launching `app` should focus an existing window, debounce an in-flight
/// startup, reclaim hung zero-window jobs, or proceed to spawn a new process.
///
/// Each entry in `running_jobs` is `(pid, job_name, launched_tick)`.
pub fn decide_launch(
    app: &str,
    windows: &[OpenWindowSnapshot],
    running_jobs: &[(u64, &str, u64)],
    recent_launches: &[(String, u64)],
    now_tick: u64,
) -> LaunchDecision {
    let Some(spec) = lookup_app_spec(app) else {
        return LaunchDecision::AllowSpawn { canonical_id: None };
    };
    if !spec.single_instance {
        return LaunchDecision::AllowSpawn { canonical_id: None };
    }

    let live_jobs: Vec<(u64, u64)> = running_jobs
        .iter()
        .filter(|&&(_, name, _)| {
            let clean = name.trim_end_matches(".elf");
            spec.job_names.contains(&clean)
        })
        .map(|&(pid, _, launched_tick)| (pid, launched_tick))
        .collect();

    // 1. Prefer an open window directly owned by a live job for this app.
    if !live_jobs.is_empty()
        && let Some(win) = windows
            .iter()
            .rev()
            .find(|w| w.id > 0 && live_jobs.iter().any(|&(pid, _)| pid == w.owner_pid))
    {
        return LaunchDecision::ActivateWindow(win.id);
    }

    // 2. Fall back to title matching (covers VM-hosted apps like Firefox and supervisor-owned windows).
    if let Some(win) = windows
        .iter()
        .rev()
        .find(|w| w.id > 0 && title_matches_spec(&w.title, spec))
    {
        return LaunchDecision::ActivateWindow(win.id);
    }

    // 3. No window yet: debounce only within the startup grace window (`LAUNCH_DEBOUNCE_TICKS`).
    //    If all matching live jobs have exceeded the grace period with 0 windows, treat them
    //    as hung/orphaned GUI processes and reclaim them before launching a fresh instance.
    if !live_jobs.is_empty() {
        let any_still_starting = live_jobs.iter().any(|&(_, launched_tick)| {
            now_tick.saturating_sub(launched_tick) < LAUNCH_DEBOUNCE_TICKS
        });
        if any_still_starting {
            return LaunchDecision::DebounceExisting;
        }
        let stale_pids = live_jobs.into_iter().map(|(pid, _)| pid).collect();
        return LaunchDecision::ReclaimAndLaunch {
            canonical_id: Some(spec.canonical_id),
            stale_pids,
        };
    }

    // 4. For async VM-backed apps (e.g. Firefox in `app-vm-srv`), debounce rapid double-clicks
    //    while the guest domain brings up its initial Wayland window.
    if spec.async_vm_backed
        && recent_launches.iter().any(|(id, ts)| {
            id == spec.canonical_id && now_tick.saturating_sub(*ts) < LAUNCH_DEBOUNCE_TICKS
        })
    {
        return LaunchDecision::DebounceExisting;
    }

    LaunchDecision::AllowSpawn {
        canonical_id: Some(spec.canonical_id),
    }
}

/// Ordered lifecycle action executed while tearing down a user desktop job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TeardownStep {
    CloseWindows,
    KillReap,
    RevokeSubject,
}

/// Closes compositor windows (before and after kill), kills/reaps, and revokes grants for
/// every auto-reaped user desktop job (preserving `keep_pid` and `sshd`). Returns the
/// terminated PIDs in order.
pub fn teardown_user_jobs<F>(
    jobs: &[JobTeardownSpec],
    keep_pid: Option<u64>,
    mut on_step: F,
) -> Vec<u64>
where
    F: FnMut(TeardownStep, u64),
{
    let mut terminated = Vec::new();
    for job in jobs {
        if job.auto_reap && Some(job.pid) != keep_pid && job.name != "sshd" {
            on_step(TeardownStep::CloseWindows, job.pid);
            on_step(TeardownStep::KillReap, job.pid);
            on_step(TeardownStep::CloseWindows, job.pid);
            on_step(TeardownStep::RevokeSubject, job.pid);
            terminated.push(job.pid);
        }
    }
    terminated
}

/// Returns indices of `PendingRBusChild` entries whose age has reached or exceeded
/// `PENDING_RBUS_TIMEOUT_TICKS`.
pub fn expired_pending_indices(created_ticks: &[u64], now_tick: u64) -> Vec<usize> {
    created_ticks
        .iter()
        .enumerate()
        .filter_map(|(idx, &created)| {
            (now_tick.saturating_sub(created) >= PENDING_RBUS_TIMEOUT_TICKS).then_some(idx)
        })
        .collect()
}

/// Records `canonical_id` launch timestamp in `recent_launches` (bounded to `MAX_RECENT_LAUNCHES`).
pub fn record_recent_launch(
    recent_launches: &mut Vec<(String, u64)>,
    canonical_id: &str,
    now_tick: u64,
) {
    if let Some(entry) = recent_launches
        .iter_mut()
        .find(|(id, _)| id == canonical_id)
    {
        entry.1 = now_tick;
        return;
    }
    if recent_launches.len() >= MAX_RECENT_LAUNCHES {
        recent_launches.remove(0);
    }
    recent_launches.push((String::from(canonical_id), now_tick));
}

/// Clears debounce entries for reaped jobs so a freshly closed app can be reopened immediately.
pub fn clear_recent_for_job_name(recent_launches: &mut Vec<(String, u64)>, job_name: &str) {
    if let Some(canonical) = canonical_id_for_job_name(job_name) {
        recent_launches.retain(|(id, _)| id != canonical);
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use alloc::{string::String, vec, vec::Vec};
    use rustic_sdk::{
        rbus::{CallRequest, DEFAULT_BOOT_GEN, SubjectId, Value},
        runtime,
    };

    use super::{
        JobTeardownSpec, LaunchDecision, OpenWindowSnapshot, TeardownStep,
        clear_recent_for_job_name, decide_launch, expired_pending_indices, record_recent_launch,
        teardown_user_jobs,
    };
    use crate::services::{
        DesktopSessionState, PendingRBusChild, RBusStack, TrackedJob, kill_and_reap,
        launchers::close_windows_for_pid,
    };

    fn query_open_windows(rbus: &mut RBusStack) -> Vec<OpenWindowSnapshot> {
        let Ok(resp) = rbus.client.call(&CallRequest {
            service: String::from("ui"),
            action: String::from("windows"),
            resource: String::from("service:ui"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        }) else {
            return Vec::new();
        };
        let Some(Value::List(items)) = resp.payload.get("windows") else {
            return Vec::new();
        };
        items
            .iter()
            .filter_map(|item| {
                let id = item.get("id").and_then(Value::as_u64)?;
                let owner_pid = item.get("owner_pid").and_then(Value::as_u64).unwrap_or(0);
                let title = item.get("title").and_then(Value::as_str).unwrap_or("");
                Some(OpenWindowSnapshot {
                    id,
                    owner_pid,
                    title: String::from(title),
                })
            })
            .collect()
    }

    fn activate_window(rbus: &mut RBusStack, window_id: u64) {
        let _ = rbus.client.call(&CallRequest {
            service: String::from("ui"),
            action: String::from("activate"),
            resource: String::from("service:ui"),
            args: vec![(String::from("window_id"), Value::U64(window_id))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        });
    }

    /// Checks whether `app` is already open or starting up; if so, focuses its window or
    /// suppresses the duplicate launch and returns `true` (caller must NOT spawn a new instance).
    /// Hung zero-window processes past `LAUNCH_DEBOUNCE_TICKS` are reclaimed cleanly and return `false`.
    pub(in crate::services) fn try_focus_or_debounce_existing(
        rbus: &mut RBusStack,
        jobs: &mut Vec<TrackedJob>,
        desktop_session: &mut DesktopSessionState,
        app: &str,
    ) -> bool {
        try_focus_or_debounce_existing_with_path(rbus, jobs, desktop_session, app, None)
    }

    /// Variant of [`try_focus_or_debounce_existing`] that also delivers an `"open_path"` action
    /// on node `0` when activating an already-open window (`files`, `editor-gui`, `store`).
    pub(in crate::services) fn try_focus_or_debounce_existing_with_path(
        rbus: &mut RBusStack,
        jobs: &mut Vec<TrackedJob>,
        desktop_session: &mut DesktopSessionState,
        app: &str,
        open_path: Option<&str>,
    ) -> bool {
        let now_tick = runtime::clock();
        let windows = query_open_windows(rbus);
        let running: Vec<(u64, &str, u64)> = jobs
            .iter()
            .map(|j| (j.pid, j.name.as_str(), j.launched_tick))
            .collect();
        match decide_launch(
            app,
            &windows,
            &running,
            &desktop_session.recent_launches,
            now_tick,
        ) {
            LaunchDecision::ActivateWindow(wid) => {
                activate_window(rbus, wid);
                if let Some((node_id, action, arg)) = super::existing_window_handoff(app, open_path)
                {
                    let _ = rbus.client.call(&CallRequest {
                        service: String::from("ui"),
                        action: String::from("action"),
                        resource: String::from("service:ui"),
                        args: vec![
                            (String::from("window_id"), Value::U64(wid)),
                            (String::from("node_id"), Value::U64(node_id)),
                            (String::from("action"), Value::Str(String::from(action))),
                            (String::from("arg"), Value::Str(String::from(arg))),
                        ],
                        expected_version: None,
                        idempotency_key: None,
                        confirmed: false,
                    });
                }
                true
            }
            LaunchDecision::DebounceExisting => true,
            LaunchDecision::ReclaimAndLaunch {
                canonical_id,
                stale_pids,
            } => {
                for pid in &stale_pids {
                    close_windows_for_pid(rbus, *pid);
                    kill_and_reap(*pid);
                    close_windows_for_pid(rbus, *pid);
                    let _ = rbus
                        .client
                        .revoke_subject(SubjectId::new(DEFAULT_BOOT_GEN, *pid));
                    if desktop_session.launcher_pid == Some(*pid) {
                        desktop_session.launcher_pid = None;
                    }
                    if desktop_session.login_gui_pid == Some(*pid) {
                        desktop_session.login_gui_pid = None;
                    }
                }
                jobs.retain(|j| !stale_pids.contains(&j.pid));
                if let Some(cid) = canonical_id {
                    record_recent_launch(&mut desktop_session.recent_launches, cid, now_tick);
                }
                false
            }
            LaunchDecision::AllowSpawn { canonical_id } => {
                if let Some(cid) = canonical_id {
                    record_recent_launch(&mut desktop_session.recent_launches, cid, now_tick);
                }
                false
            }
        }
    }

    /// Cleanly closes all compositor windows (before and after kill), terminates user desktop
    /// jobs, and revokes their broker grants so zero ghost windows survive logout.
    pub(in crate::services) fn terminate_user_desktop_jobs(
        jobs: &mut Vec<TrackedJob>,
        rbus: &mut RBusStack,
        desktop_session: &mut DesktopSessionState,
        keep_pid: Option<u64>,
    ) {
        let specs: Vec<JobTeardownSpec> = jobs
            .iter()
            .map(|j| JobTeardownSpec {
                pid: j.pid,
                auto_reap: j.auto_reap,
                name: j.name.clone(),
            })
            .collect();
        let terminated = teardown_user_jobs(&specs, keep_pid, |step, pid| match step {
            TeardownStep::CloseWindows => close_windows_for_pid(rbus, pid),
            TeardownStep::KillReap => kill_and_reap(pid),
            TeardownStep::RevokeSubject => {
                let _ = rbus
                    .client
                    .revoke_subject(SubjectId::new(DEFAULT_BOOT_GEN, pid));
            }
        });
        jobs.retain(|j| !terminated.contains(&j.pid));
        if desktop_session
            .launcher_pid
            .is_some_and(|p| terminated.contains(&p))
        {
            desktop_session.launcher_pid = None;
        }
        if desktop_session
            .login_gui_pid
            .is_some_and(|p| terminated.contains(&p))
        {
            desktop_session.login_gui_pid = None;
        }
        if keep_pid.is_none() {
            desktop_session.recent_launches.clear();
        }
    }

    /// Cleanly closes compositor windows and terminates all remaining jobs/pending children
    /// during system shutdown or reboot.
    pub(in crate::services) fn shutdown_user_jobs(
        jobs: &mut Vec<TrackedJob>,
        pending_rbus: &mut Vec<PendingRBusChild>,
        rbus: &mut Option<RBusStack>,
    ) {
        if let Some(broker) = rbus.as_mut() {
            for job in jobs.iter() {
                close_windows_for_pid(broker, job.pid);
            }
        }
        for child in pending_rbus.drain(..) {
            kill_and_reap(child.pid);
            if let Some(broker) = rbus.as_mut() {
                let _ = broker
                    .client
                    .revoke_subject(SubjectId::new(DEFAULT_BOOT_GEN, child.pid));
            }
        }
        for job in jobs.drain(..) {
            kill_and_reap(job.pid);
            if let Some(broker) = rbus.as_mut() {
                close_windows_for_pid(broker, job.pid);
                let _ = broker
                    .client
                    .revoke_subject(SubjectId::new(DEFAULT_BOOT_GEN, job.pid));
            }
        }
    }

    /// Reaps abandoned `PendingRBusChild` entries older than `PENDING_RBUS_TIMEOUT_TICKS`
    /// so client/job slots never leak over multi-hour uptime.
    pub(in crate::services) fn sweep_expired_pending_rbus(
        pending_rbus: &mut Vec<PendingRBusChild>,
        rbus: &mut Option<RBusStack>,
    ) {
        if pending_rbus.is_empty() {
            return;
        }
        let now_tick = runtime::clock();
        let created: Vec<u64> = pending_rbus.iter().map(|c| c.created_tick).collect();
        let expired = expired_pending_indices(&created, now_tick);
        for idx in expired.into_iter().rev() {
            let child = pending_rbus.swap_remove(idx);
            kill_and_reap(child.pid);
            if let Some(broker) = rbus.as_mut() {
                close_windows_for_pid(broker, child.pid);
                let _ = broker
                    .client
                    .revoke_subject(SubjectId::new(DEFAULT_BOOT_GEN, child.pid));
            }
        }
    }

    /// Closes any windows owned by `pid` and revokes its RBus grants after termination.
    pub(in crate::services) fn cleanup_terminated_pid(rbus: &mut Option<RBusStack>, pid: u64) {
        if let Some(broker) = rbus.as_mut() {
            close_windows_for_pid(broker, pid);
            let _ = broker
                .client
                .revoke_subject(SubjectId::new(DEFAULT_BOOT_GEN, pid));
        }
    }

    /// Updates `desktop_session` after `reap_launcher_jobs` reaps exited child processes.
    pub(in crate::services) fn on_jobs_reaped(
        desktop_session: &mut DesktopSessionState,
        reaped: &[(u64, String)],
    ) {
        for (pid, name) in reaped {
            if desktop_session.launcher_pid == Some(*pid) {
                desktop_session.launcher_pid = None;
            }
            if desktop_session.login_gui_pid == Some(*pid) {
                desktop_session.login_gui_pid = None;
            }
            clear_recent_for_job_name(&mut desktop_session.recent_launches, name);
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub(super) use guest::{
    cleanup_terminated_pid, on_jobs_reaped, shutdown_user_jobs, sweep_expired_pending_rbus,
    terminate_user_desktop_jobs, try_focus_or_debounce_existing,
    try_focus_or_debounce_existing_with_path,
};

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn win(id: u64, owner_pid: u64, title: &str) -> OpenWindowSnapshot {
        OpenWindowSnapshot {
            id,
            owner_pid,
            title: String::from(title),
        }
    }

    #[test]
    fn existing_window_focuses_instead_of_spawning_duplicate() {
        let windows = vec![
            win(1, 20, "RusticOS Terminal"),
            win(2, 21, "RusticOS Settings"),
        ];
        let jobs = [(20, "desktop-term", 100), (21, "settings", 100)];
        let recent = Vec::new();

        assert_eq!(
            decide_launch("settings", &windows, &jobs, &recent, 500),
            LaunchDecision::ActivateWindow(2)
        );
        assert_eq!(
            decide_launch("terminal", &windows, &jobs, &recent, 500),
            LaunchDecision::ActivateWindow(1)
        );
        // Explicit multi-instance "New Terminal" always spawns.
        assert_eq!(
            decide_launch("new_terminal", &windows, &jobs, &recent, 500),
            LaunchDecision::AllowSpawn { canonical_id: None }
        );
        // Unopened app spawns cleanly.
        assert_eq!(
            decide_launch("files", &windows, &jobs, &recent, 500),
            LaunchDecision::AllowSpawn {
                canonical_id: Some("files")
            }
        );
    }

    #[test]
    fn live_job_without_window_yet_debounces_within_grace_and_reclaims_when_hung() {
        let windows = Vec::new();
        let jobs = [(42, "settings", 100)];
        let mut recent = Vec::new();
        record_recent_launch(&mut recent, "settings", 100);

        // Within startup grace window (< 300 ticks) -> debounce double-click.
        assert_eq!(
            decide_launch("settings", &windows, &jobs, &recent, 110),
            LaunchDecision::DebounceExisting
        );
        assert_eq!(
            decide_launch("settings", &windows, &jobs, &recent, 399),
            LaunchDecision::DebounceExisting
        );

        // At/past startup grace window (>= 300 ticks) with 0 windows -> reclaim hung PID & launch fresh!
        assert_eq!(
            decide_launch("settings", &windows, &jobs, &recent, 400),
            LaunchDecision::ReclaimAndLaunch {
                canonical_id: Some("settings"),
                stale_pids: vec![42],
            }
        );

        // Once the app exits and is reaped, it can be reopened immediately.
        clear_recent_for_job_name(&mut recent, "settings");
        assert_eq!(
            decide_launch("settings", &windows, &[], &recent, 405),
            LaunchDecision::AllowSpawn {
                canonical_id: Some("settings")
            }
        );
    }

    #[test]
    fn firefox_and_browser_tab_are_distinct_specs_and_handoff_open_path_works() {
        let mut recent = Vec::new();
        assert_eq!(
            decide_launch("firefox", &[], &[], &recent, 1000),
            LaunchDecision::AllowSpawn {
                canonical_id: Some("firefox")
            }
        );
        record_recent_launch(&mut recent, "firefox", 1000);
        // Second click 500ms later while Linux VM brings up Firefox -> debounced.
        assert_eq!(
            decide_launch("firefox:https://rusticos.dev", &[], &[], &recent, 1050),
            LaunchDecision::DebounceExisting
        );
        // Clicking "Open in Firefox" while browser-tab is already open MUST NOT just focus browser-tab!
        let tab_jobs = [(77, "browser-tab", 2000)];
        let tab_wins = vec![win(9, 77, "Example — RusticBrowser")];
        assert_eq!(
            decide_launch(
                "firefox:https://rusticos.dev",
                &tab_wins,
                &tab_jobs,
                &[],
                2050
            ),
            LaunchDecision::AllowSpawn {
                canonical_id: Some("firefox")
            }
        );
        // After Firefox opens its Wayland window (owned by app-vm-srv PID 99), focus Firefox.
        let ff_windows = vec![
            win(7, 99, "Mozilla Firefox"),
            win(9, 77, "Example — RusticBrowser"),
        ];
        assert_eq!(
            decide_launch("firefox", &ff_windows, &tab_jobs, &[], 2100),
            LaunchDecision::ActivateWindow(7)
        );
        // Native browser fallback (`browser-tab` job) is recognized by browser spec!
        assert_eq!(canonical_id_for_job_name("browser-tab"), Some("browser"));
        assert_eq!(
            decide_launch("browser", &tab_wins, &tab_jobs, &[], 2050),
            LaunchDecision::ActivateWindow(9)
        );
        assert_eq!(
            decide_launch("browser", &[], &tab_jobs, &[], 2300),
            LaunchDecision::ReclaimAndLaunch {
                canonical_id: Some("browser"),
                stale_pids: vec![77],
            }
        );
        // `files:<path>`, `editor`, and `store` activate existing windows and deliver `"open_path"`.
        let app_wins = vec![
            win(11, 31, "RusticOS Files"),
            win(12, 32, "RusticOS Editor"),
            win(13, 33, "RusticOS Store"),
        ];
        let app_jobs = [
            (31, "files", 100),
            (32, "editor-gui", 100),
            (33, "store", 100),
        ];
        assert_eq!(
            decide_launch("files:/home/joe/Downloads", &app_wins, &app_jobs, &[], 500),
            LaunchDecision::ActivateWindow(11)
        );
        assert_eq!(
            existing_window_handoff("files:/home/joe/Downloads", None),
            Some((0, "open_path", "/home/joe/Downloads"))
        );
        assert_eq!(
            existing_window_handoff("editor", Some("/work/main.rs")),
            Some((0, "open_path", "/work/main.rs"))
        );
        assert_eq!(
            existing_window_handoff("store", Some("/tmp/demo.rpkg")),
            Some((0, "open_path", "/tmp/demo.rpkg"))
        );
    }

    #[test]
    fn aliases_resolve_consistently_across_dock_tray_and_spotlight() {
        let windows = vec![win(3, 50, "Agents & Approvals"), win(4, 51, "Spotlight")];
        assert_eq!(
            decide_launch("guard", &windows, &[], &[], 200),
            LaunchDecision::ActivateWindow(3)
        );
        assert_eq!(
            decide_launch("approvals", &windows, &[], &[], 200),
            LaunchDecision::ActivateWindow(3)
        );
        assert_eq!(
            decide_launch("shield", &windows, &[], &[], 200),
            LaunchDecision::ActivateWindow(3)
        );
        assert_eq!(
            decide_launch("apps", &windows, &[], &[], 200),
            LaunchDecision::ActivateWindow(4)
        );
        assert_eq!(
            decide_launch("spotlight", &windows, &[], &[], 200),
            LaunchDecision::ActivateWindow(4)
        );
        assert_eq!(
            lookup_app_spec("copilot").map(|s| s.canonical_id),
            Some("ai")
        );
        assert_eq!(
            lookup_app_spec("editor").map(|s| s.canonical_id),
            Some("notes")
        );
    }

    #[test]
    fn settings_tab_aliases_activate_existing_and_map_tab_nodes() {
        let windows = vec![win(2, 21, "RusticOS Settings")];
        let jobs = [(21, "settings", 100)];
        assert_eq!(
            decide_launch("settings:wifi", &windows, &jobs, &[], 300),
            LaunchDecision::ActivateWindow(2)
        );
        assert_eq!(
            decide_launch("settings:wifi", &[], &[], &[], 300),
            LaunchDecision::AllowSpawn {
                canonical_id: Some("settings")
            }
        );
        assert_eq!(settings_tab_node_id("settings:wifi"), Some(70));
        assert_eq!(settings_tab_node_id("settings:bluetooth"), Some(220));
        assert_eq!(settings_tab_node_id("settings:network"), Some(35));
        assert_eq!(settings_tab_node_id("settings"), None);
    }

    #[test]
    fn logout_teardown_closes_windows_before_and_after_kill_and_preserves_sshd() {
        let jobs = vec![
            JobTeardownSpec {
                pid: 10,
                auto_reap: true,
                name: String::from("settings"),
            },
            JobTeardownSpec {
                pid: 11,
                auto_reap: true,
                name: String::from("sshd"),
            },
            JobTeardownSpec {
                pid: 12,
                auto_reap: false,
                name: String::from("user-job"),
            },
            JobTeardownSpec {
                pid: 13,
                auto_reap: true,
                name: String::from("files"),
            },
        ];
        let mut events: Vec<(TeardownStep, u64)> = Vec::new();
        let terminated = teardown_user_jobs(&jobs, Some(13), |step, pid| events.push((step, pid)));
        assert_eq!(terminated, vec![10]);
        assert_eq!(
            events,
            vec![
                (TeardownStep::CloseWindows, 10),
                (TeardownStep::KillReap, 10),
                (TeardownStep::CloseWindows, 10),
                (TeardownStep::RevokeSubject, 10),
            ]
        );
    }

    #[test]
    fn expired_pending_rbus_sweep_reclaims_entries_at_or_beyond_1500_ticks() {
        let created = [100, 500, 1_500, 1_601];
        assert_eq!(expired_pending_indices(&created, 1_599), vec![]);
        assert_eq!(expired_pending_indices(&created, 1_600), vec![0]);
        assert_eq!(expired_pending_indices(&created, 3_000), vec![0, 1, 2]);
    }
}
