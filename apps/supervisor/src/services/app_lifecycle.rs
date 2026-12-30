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

/// Decision made before spawning a desktop app process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaunchDecision {
    /// Proceed with spawning the app, recording `canonical_id` if present.
    AllowSpawn { canonical_id: Option<&'static str> },
    /// An instance window is already open; focus/raise it instead of spawning a duplicate.
    ActivateWindow(u64),
    /// An instance is already starting up (live job or recent VM launch); suppress duplicate.
    DebounceExisting,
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
        job_names: &["browser"],
        title_keywords: &["firefox", "browser"],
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
        "browser" | "firefox" | "browser-fallback" => "browser",
        "files" => "files",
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
/// startup, or proceed to spawn a new process.
pub fn decide_launch(
    app: &str,
    windows: &[OpenWindowSnapshot],
    running_jobs: &[(u64, &str)],
    recent_launches: &[(String, u64)],
    now_tick: u64,
) -> LaunchDecision {
    let Some(spec) = lookup_app_spec(app) else {
        return LaunchDecision::AllowSpawn { canonical_id: None };
    };
    if !spec.single_instance {
        return LaunchDecision::AllowSpawn { canonical_id: None };
    }

    let live_pids: Vec<u64> = running_jobs
        .iter()
        .filter(|&&(_, name)| {
            let clean = name.trim_end_matches(".elf");
            spec.job_names.contains(&clean)
        })
        .map(|&(pid, _)| pid)
        .collect();

    // 1. Prefer an open window directly owned by a live job for this app.
    if !live_pids.is_empty()
        && let Some(win) = windows
            .iter()
            .rev()
            .find(|w| w.id > 0 && live_pids.contains(&w.owner_pid))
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

    // 3. No window yet: if the process is already alive and initializing, suppress duplicate.
    if !live_pids.is_empty() {
        return LaunchDecision::DebounceExisting;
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
        rbus::{CallRequest, Value},
        runtime,
    };

    use super::{
        LaunchDecision, OpenWindowSnapshot, clear_recent_for_job_name, decide_launch,
        record_recent_launch,
    };
    use crate::services::{DesktopSessionState, RBusStack, TrackedJob};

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
    pub(in crate::services) fn try_focus_or_debounce_existing(
        rbus: &mut RBusStack,
        jobs: &[TrackedJob],
        desktop_session: &mut DesktopSessionState,
        app: &str,
    ) -> bool {
        let now_tick = runtime::clock();
        let windows = query_open_windows(rbus);
        let running: Vec<(u64, &str)> = jobs.iter().map(|j| (j.pid, j.name.as_str())).collect();
        match decide_launch(
            app,
            &windows,
            &running,
            &desktop_session.recent_launches,
            now_tick,
        ) {
            LaunchDecision::ActivateWindow(wid) => {
                activate_window(rbus, wid);
                if let Some(node_id) = super::settings_tab_node_id(app) {
                    let _ = rbus.client.call(&CallRequest {
                        service: String::from("ui"),
                        action: String::from("action"),
                        resource: String::from("service:ui"),
                        args: vec![
                            (String::from("window_id"), Value::U64(wid)),
                            (String::from("node_id"), Value::U64(node_id)),
                            (String::from("action"), Value::Str(String::from("click"))),
                            (String::from("arg"), Value::Str(String::new())),
                        ],
                        expected_version: None,
                        idempotency_key: None,
                        confirmed: false,
                    });
                }
                true
            }
            LaunchDecision::DebounceExisting => true,
            LaunchDecision::AllowSpawn { canonical_id } => {
                if let Some(cid) = canonical_id {
                    record_recent_launch(&mut desktop_session.recent_launches, cid, now_tick);
                }
                false
            }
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
            clear_recent_for_job_name(&mut desktop_session.recent_launches, name);
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub(super) use guest::{on_jobs_reaped, try_focus_or_debounce_existing};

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
        let jobs = [(20, "desktop-term"), (21, "settings")];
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
    fn live_job_without_window_yet_debounces_double_click_and_allows_reopen_after_reap() {
        let windows = Vec::new();
        let jobs = [(42, "settings")];
        let mut recent = Vec::new();
        record_recent_launch(&mut recent, "settings", 100);

        // Live job initializing (window not open yet) -> debounce.
        assert_eq!(
            decide_launch("settings", &windows, &jobs, &recent, 110),
            LaunchDecision::DebounceExisting
        );

        // Once the app exits and is reaped, it can be reopened immediately.
        clear_recent_for_job_name(&mut recent, "settings");
        assert_eq!(
            decide_launch("settings", &windows, &[], &recent, 115),
            LaunchDecision::AllowSpawn {
                canonical_id: Some("settings")
            }
        );
    }

    #[test]
    fn vm_backed_browser_matches_firefox_title_and_debounces_cold_start() {
        let mut recent = Vec::new();
        assert_eq!(
            decide_launch("browser", &[], &[], &recent, 1000),
            LaunchDecision::AllowSpawn {
                canonical_id: Some("browser")
            }
        );
        record_recent_launch(&mut recent, "browser", 1000);
        // Second click 500ms later while Linux VM brings up Firefox -> debounced.
        assert_eq!(
            decide_launch("firefox", &[], &[], &recent, 1050),
            LaunchDecision::DebounceExisting
        );
        // After Firefox opens its Wayland window (owned by app-vm-srv PID 99), focus it.
        let windows = vec![win(7, 99, "Mozilla Firefox")];
        assert_eq!(
            decide_launch("browser", &windows, &[], &recent, 1500),
            LaunchDecision::ActivateWindow(7)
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
            decide_launch("apps", &windows, &[], &[], 200),
            LaunchDecision::ActivateWindow(4)
        );
    }

    #[test]
    fn settings_tab_aliases_activate_existing_and_map_tab_nodes() {
        let windows = vec![win(2, 21, "RusticOS Settings")];
        let jobs = [(21, "settings")];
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
}
