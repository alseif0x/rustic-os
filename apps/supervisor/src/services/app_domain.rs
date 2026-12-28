// SPDX-License-Identifier: Apache-2.0
//! Least-privilege Ring-3 Linux App-Domain VM (`/bin/app-vm-srv.elf`) lifecycle
//! management and default browser routing (Firefox in Linux App-Domain with
//! graceful offline `/bin/browser-tab.elf` fallback) (`M103`).
#![forbid(unsafe_code)]

use alloc::{format, string::String, vec, vec::Vec};

use rustic_sdk::{
    abi::runtime as abi,
    rbus::{ActionMask, CallRequest, ConfirmationPolicy, ResourceScope, Value},
};

/// Standalone Ring-3 App-Domain VMM ELF path on `RusticFS`.
pub(crate) const APP_VM_SRV_ELF_PATH: &str = "/bin/app-vm-srv.elf";
/// Tracked job name recorded for the managed Linux App-Domain VMM.
pub(crate) const APP_VM_JOB_NAME: &str = "app-vm-srv";
/// Offline Linux App-Domain guest kernel bundle path.
pub(crate) const LINUX_APP_BUNDLE_BZIMAGE: &str = "/var/pkg/app-domain/bzImage";
/// Read-only RBus workspace scope granting `app-vm-srv` access to its bundle directory.
pub(crate) const APP_DOMAIN_BUNDLE_SCOPE: &str = "/var/pkg/app-domain";
/// Persisted default browser home URL path.
pub(crate) const BROWSER_HOME_PATH: &str = "/etc/browser/home.txt";
/// Fallback home URL when `/etc/browser/home.txt` is absent or invalid.
pub(crate) const DEFAULT_BROWSER_URL: &str = "about:home";
/// Fallback confined home directory when active session home is missing or invalid.
pub(crate) const DEFAULT_APP_VM_HOME: &str = "/home/rustic";
/// Default App-Domain VM memory allocation in MiB.
pub(crate) const DEFAULT_APP_VM_RAM_MIB: u64 = 1024;
/// Minimum clamped App-Domain VM memory allocation in MiB.
pub(crate) const MIN_APP_VM_RAM_MIB: u64 = 256;
/// Maximum clamped App-Domain VM memory allocation in MiB.
pub(crate) const MAX_APP_VM_RAM_MIB: u64 = 4096;
/// Maximum accepted browser launch URL length in bytes (matching `apps.launch`).
pub(crate) const MAX_BROWSER_URL_BYTES: usize = 512;
/// Least-privilege Ring-0 control opcode granting `allow_vm` without `allow_device`.
pub(crate) const VM_GRANT_ABI_OP: u64 = abi::VM_GRANT;

/// Resolved default-browser execution backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BrowserRoute {
    /// Launch full Mozilla Firefox inside the isolated Linux App-Domain VM.
    LinuxFirefox,
    /// Launch the native offline Ring-3 `/bin/browser-tab.elf` fallback.
    NativeFallback,
}

/// Pure routing decision choosing between Linux App-Domain Firefox and native `browser-tab`.
///
/// - `force_fallback == true` always selects [`BrowserRoute::NativeFallback`].
/// - `default_browser == "browser-tab"` always selects [`BrowserRoute::NativeFallback`].
/// - `default_browser` of `"firefox"` or `"auto"` selects [`BrowserRoute::LinuxFirefox`]
///   when `(linux_running && firefox_available) || bundle_present`, and falls back cleanly
///   to [`BrowserRoute::NativeFallback`] otherwise.
pub(crate) fn choose_browser_route(
    default_browser: &str,
    linux_running: bool,
    firefox_available: bool,
    bundle_present: bool,
    force_fallback: bool,
) -> BrowserRoute {
    if force_fallback {
        return BrowserRoute::NativeFallback;
    }
    match default_browser.trim() {
        "browser-tab" => BrowserRoute::NativeFallback,
        "firefox" | "auto" => {
            if (linux_running && firefox_available) || bundle_present {
                BrowserRoute::LinuxFirefox
            } else {
                BrowserRoute::NativeFallback
            }
        }
        _ => BrowserRoute::NativeFallback,
    }
}

/// Validates and sanitizes a browser launch URL matching `rbus-broker`'s `apps.launch`
/// contract (`http://`, `https://`, `about:`, or traversal-free `/home/...`).
///
/// Rejects empty strings, ASCII control characters, embedded whitespace, lengths above
/// `512` bytes, dangerous schemes (`javascript:`, `data:`, `file://`), and non-`/home/` paths.
pub(crate) fn sanitize_browser_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_BROWSER_URL_BYTES
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        return None;
    }
    let allowed = if let Some(rest) = trimmed.strip_prefix("http://") {
        !rest.is_empty() && !rest.starts_with('/')
    } else if let Some(rest) = trimmed.strip_prefix("https://") {
        !rest.is_empty() && !rest.starts_with('/')
    } else if let Some(rest) = trimmed.strip_prefix("about:") {
        !rest.is_empty()
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    } else if let Some(rest) = trimmed.strip_prefix("/home/") {
        !rest.is_empty() && !trimmed.contains("..") && !trimmed.contains('\\')
    } else {
        false
    };
    allowed.then(|| String::from(trimmed))
}

/// Resolves the effective startup URL from an explicit override, persisted
/// `/etc/browser/home.txt` contents, or `about:home`.
pub(crate) fn resolve_browser_home_url(
    explicit_url: Option<&str>,
    home_file_text: Option<&str>,
) -> String {
    if let Some(raw) = explicit_url
        && let Some(clean) = sanitize_browser_url(raw)
    {
        return clean;
    }
    if let Some(text) = home_file_text
        && let Some(first_line) = text.lines().map(str::trim).find(|line| !line.is_empty())
        && let Some(clean) = sanitize_browser_url(first_line)
    {
        return clean;
    }
    String::from(DEFAULT_BROWSER_URL)
}

/// Normalizes an active session home directory to a strict `/home/<user>` path accepted by
/// `app-vm-srv`'s `validate_home_root`, falling back to `/home/rustic` on invalid input.
pub(crate) fn normalize_app_vm_home(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.contains('\\') || trimmed.contains('\0') || trimmed.contains("..") {
        return String::from(DEFAULT_APP_VM_HOME);
    }
    let mut segs = trimmed.split('/').filter(|s| !s.is_empty());
    let Some(first) = segs.next() else {
        return String::from(DEFAULT_APP_VM_HOME);
    };
    let Some(user) = segs.next() else {
        return String::from(DEFAULT_APP_VM_HOME);
    };
    if first != "home"
        || segs.next().is_some()
        || user.is_empty()
        || user.len() > 64
        || user == "."
        || user == ".."
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return String::from(DEFAULT_APP_VM_HOME);
    }
    format!("/home/{user}")
}

/// Formats strict whitespace-separated bootstrap arguments for `/bin/app-vm-srv.elf`
/// matching `rustic_app_vm_srv::AppVmArgs::parse_strict`.
pub(crate) fn format_app_vm_args(
    user_home: &str,
    domain: &str,
    ram_mib: u64,
    vfs_ep: u64,
) -> String {
    let home = normalize_app_vm_home(user_home);
    let dom = if domain.trim() == "windows" {
        "windows"
    } else {
        "linux"
    };
    let clamped_ram = ram_mib.clamp(MIN_APP_VM_RAM_MIB, MAX_APP_VM_RAM_MIB);
    format!("home={home} domain={dom} ram_mib={clamped_ram} vfs_ep={vfs_ep}")
}

/// Formats native `/bin/browser-tab.elf` launch arguments for a sanitized URL.
pub(crate) fn format_browser_tab_args(url: &str) -> String {
    let safe_url = sanitize_browser_url(url).unwrap_or_else(|| String::from(DEFAULT_BROWSER_URL));
    let ip_part = if safe_url.contains(".rustic.test") || safe_url.contains("10.0.2.2") {
        " ip=10.0.2.2"
    } else {
        ""
    };
    format!(
        "mode=interactive max_events=0 timeout_ticks=0 win_x=650 win_y=40 win_w=584 win_h=680{ip_part} url={safe_url}"
    )
}

/// Builds the explicit least-privilege `ADR-0002` RBus grants issued to `/bin/app-vm-srv.elf`.
pub(crate) fn app_vm_srv_grants(
    user_home: &str,
) -> Vec<(ResourceScope, ActionMask, ConfirmationPolicy)> {
    let home = normalize_app_vm_home(user_home);
    vec![
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("apps")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("audio")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("session")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(home),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from(APP_DOMAIN_BUNDLE_SCOPE)),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
    ]
}

/// Parsed subset of `apps.status` RBus telemetry used by supervisor routing and launch logic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AppsStatusSnapshot {
    pub(crate) default_browser: String,
    pub(crate) linux_running: bool,
    pub(crate) firefox_available: bool,
    pub(crate) bundle_present: bool,
    pub(crate) linux_enabled: bool,
    pub(crate) ram_mib: u64,
    pub(crate) pending_count: u64,
}

impl Default for AppsStatusSnapshot {
    fn default() -> Self {
        Self {
            default_browser: String::from("auto"),
            linux_running: false,
            firefox_available: false,
            bundle_present: false,
            linux_enabled: true,
            ram_mib: DEFAULT_APP_VM_RAM_MIB,
            pending_count: 0,
        }
    }
}

impl AppsStatusSnapshot {
    pub(crate) fn from_payload(payload: &Value) -> Self {
        let default_browser = payload
            .get("default_browser")
            .and_then(Value::as_str)
            .map(String::from)
            .unwrap_or_else(|| String::from("auto"));
        let linux_running = payload
            .get("linux_running")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let firefox_available = payload
            .get("firefox_available")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let bundle_present = payload
            .get("bundle_present")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let linux_enabled = payload
            .get("linux_enabled")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let ram_mib = payload
            .get("ram_mib")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_APP_VM_RAM_MIB)
            .clamp(MIN_APP_VM_RAM_MIB, MAX_APP_VM_RAM_MIB);
        let pending_count = payload
            .get("pending_count")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        Self {
            default_browser,
            linux_running,
            firefox_available,
            bundle_present,
            linux_enabled,
            ram_mib,
            pending_count,
        }
    }
}

/// Builds an `apps.status` RBus query request.
pub(crate) fn build_apps_status_request() -> CallRequest {
    CallRequest {
        service: String::from("apps"),
        action: String::from("status"),
        resource: String::from("service:apps"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

/// Builds an `apps.launch` RBus request targeting Linux App-Domain Firefox with a sanitized URL.
pub(crate) fn build_firefox_launch_request(url: &str) -> CallRequest {
    let safe_url = sanitize_browser_url(url).unwrap_or_else(|| String::from(DEFAULT_BROWSER_URL));
    CallRequest {
        service: String::from("apps"),
        action: String::from("launch"),
        resource: String::from("service:apps"),
        args: vec![
            (String::from("app_id"), Value::Str(String::from("firefox"))),
            (String::from("domain"), Value::Str(String::from("linux"))),
            (String::from("url"), Value::Str(safe_url)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use rustic_sdk::{
        rbus::{AutonomyMode, DEFAULT_BOOT_GEN, GrantIssuePayload, SubjectId},
        runtime,
        vfs::VfsRights,
    };

    use super::super::{
        DesktopSessionState, LauncherSpec, MAX_JOBS, PendingRBusChild, RBusStack, TrackedJob,
        VfsStack, connect_unprivileged_rbus,
        desktop::{notify_desktop_toast, query_active_session},
        kill_and_reap,
        launchers::{bind_app_firewall_role, build_arg_vmo, spawn_launcher_elf},
        share_arg_vmo, try_reap,
    };

    /// Minimum tick interval between background checks for queued `apps.launch` commands
    /// when the Linux App-Domain bundle exists on disk but `app-vm-srv` is not running yet.
    const APP_DOMAIN_PENDING_POLL_TICKS: u64 = 100;

    fn is_app_vm_job_live(jobs: &mut Vec<TrackedJob>, rbus: &mut RBusStack) -> bool {
        let mut idx = 0usize;
        while idx < jobs.len() {
            if jobs[idx].name == APP_VM_JOB_NAME {
                if try_reap(jobs[idx].pid) {
                    let pid = jobs.swap_remove(idx).pid;
                    let _ = rbus
                        .client
                        .revoke_subject(SubjectId::new(DEFAULT_BOOT_GEN, pid));
                    continue;
                }
                return true;
            }
            idx += 1;
        }
        false
    }

    fn has_linux_app_bundle(vfs: &mut VfsStack) -> bool {
        vfs.client.stat(APP_VM_SRV_ELF_PATH).is_ok()
            && vfs.client.stat(LINUX_APP_BUNDLE_BZIMAGE).is_ok()
    }

    fn query_apps_status(rbus: &mut RBusStack) -> AppsStatusSnapshot {
        let req = build_apps_status_request();
        match rbus.client.call(&req) {
            Ok(resp) if resp.status.is_ok() => AppsStatusSnapshot::from_payload(&resp.payload),
            _ => AppsStatusSnapshot::default(),
        }
    }

    /// Ensures the standalone Ring-3 `/bin/app-vm-srv.elf` Linux App-Domain VMM is running
    /// under least-privilege `abi::VM_GRANT` (`23`, NEVER `allow_device`).
    ///
    /// Returns `false` immediately without spawning or stalling when `/bin/app-vm-srv.elf`
    /// or `/var/pkg/app-domain/bzImage` is absent (e.g., CI QEMU images without a bundle).
    pub(in super::super) fn ensure_linux_app_domain_running(
        me: u64,
        vfs: &mut VfsStack,
        rbus: &mut RBusStack,
        jobs: &mut Vec<TrackedJob>,
        pending_rbus: &[PendingRBusChild],
    ) -> bool {
        if is_app_vm_job_live(jobs, rbus) {
            return true;
        }
        if !has_linux_app_bundle(vfs) {
            return false;
        }
        if jobs.len() + pending_rbus.len() >= MAX_JOBS {
            return false;
        }
        let status = query_apps_status(rbus);
        if !status.linux_enabled {
            return false;
        }
        let (_, active_home, _) = query_active_session(rbus);
        let user_home = normalize_app_vm_home(&active_home);
        let _ = vfs.client.mkdir("/home");
        let _ = vfs.client.mkdir(&user_home);

        let Ok((elf_vmo, elf_len)) = vfs.client.read_into_vmo(APP_VM_SRV_ELF_PATH) else {
            return false;
        };
        let Ok(spawned) = runtime::control([
            abi::SPAWN_ELF_VMO,
            elf_vmo.handle(),
            elf_len as u64,
            0,
            0,
            0,
            0,
            0,
        ]) else {
            drop(elf_vmo);
            return false;
        };
        let child_pid = spawned[0];
        drop(elf_vmo);

        // Least-privilege VM capability: grants `allow_vm` while dormant and NEVER `allow_device`.
        if runtime::control([VM_GRANT_ABI_OP, child_pid, 0, 0, 0, 0, 0, 0]).is_err() {
            kill_and_reap(child_pid);
            return false;
        }

        // Attach a single VFS client covering `/var/pkg/app-domain` (streamed READ) and
        // `/home/<user>` (strictly confined inside `app-vm-srv`'s `VfsFsBackend`).
        // Explicitly omits `VfsRights::SNAPSHOT` and `VfsRights::ADMIN`.
        let Ok(vfs_pair) = runtime::control([abi::CONNECT, vfs.vfs_pid, child_pid, 0, 0, 0, 0, 0])
        else {
            kill_and_reap(child_pid);
            return false;
        };
        let (vfs_ep, child_vfs_ep) = (vfs_pair[0], vfs_pair[1]);
        if vfs
            .client
            .add_client(
                vfs_ep,
                child_pid,
                VfsRights::READ | VfsRights::WRITE | VfsRights::CREATE | VfsRights::DELETE,
                "/",
            )
            .is_err()
        {
            let _ = runtime::control([abi::CLOSE_ENDPOINT, vfs.vfs_pid, vfs_ep, 0, 0, 0, 0, 0]);
            kill_and_reap(child_pid);
            return false;
        }

        let args = format_app_vm_args(&user_home, "linux", status.ram_mib, child_vfs_ep);
        let Some((arg_vmo, arg_len)) = build_arg_vmo(&args) else {
            kill_and_reap(child_pid);
            return false;
        };
        let Ok(child_arg_vmo) = share_arg_vmo(me, child_pid, arg_vmo) else {
            kill_and_reap(child_pid);
            return false;
        };

        let Ok(child_rbus_ep) = connect_unprivileged_rbus(rbus, child_pid) else {
            kill_and_reap(child_pid);
            return false;
        };

        let subject = SubjectId::new(DEFAULT_BOOT_GEN, child_pid);
        for (scope, actions, confirmation) in app_vm_srv_grants(&user_home) {
            let payload = GrantIssuePayload {
                subject,
                scope,
                actions,
                autonomy: AutonomyMode::Delegated,
                confirmation,
                expires_tick: None,
                snapshot_name: None,
            };
            if rbus.client.grant_issue(&payload).is_err() {
                let _ = rbus.client.revoke_subject(subject);
                kill_and_reap(child_pid);
                return false;
            }
        }

        if runtime::control([
            abi::START,
            child_pid,
            child_rbus_ep,
            child_arg_vmo,
            arg_len as u64,
            0,
            0,
            0,
        ])
        .is_err()
        {
            let _ = rbus.client.revoke_subject(subject);
            kill_and_reap(child_pid);
            return false;
        }

        jobs.push(TrackedJob {
            pid: child_pid,
            auto_reap: true,
            name: String::from(APP_VM_JOB_NAME),
        });
        true
    }

    /// Launches the native offline Ring-3 `/bin/browser-tab.elf` fallback browser.
    pub(in super::super) fn launch_browser_tab_native(
        me: u64,
        vfs: &mut VfsStack,
        rbus: &mut RBusStack,
        jobs: &mut Vec<TrackedJob>,
        pending_rbus: &[PendingRBusChild],
        url: &str,
    ) {
        let args = format_browser_tab_args(url);
        let (_, active_home, _) = query_active_session(rbus);
        let user_home = normalize_app_vm_home(&active_home);
        let _ = vfs.client.mkdir("/home");
        let _ = vfs.client.mkdir(&user_home);
        let grants = [
            (
                ResourceScope::Service(String::from("net")),
                ActionMask::READ | ActionMask::WRITE,
                ConfirmationPolicy::None,
            ),
            (
                ResourceScope::Service(String::from("ui")),
                ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
                ConfirmationPolicy::None,
            ),
            (
                ResourceScope::Service(String::from("js")),
                ActionMask::READ | ActionMask::WRITE,
                ConfirmationPolicy::None,
            ),
            (
                ResourceScope::Service(String::from("session")),
                ActionMask::READ,
                ConfirmationPolicy::None,
            ),
            (
                ResourceScope::Workspace(user_home),
                ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
                ConfirmationPolicy::None,
            ),
        ];
        if let Some(pid) = spawn_launcher_elf(
            me,
            vfs,
            rbus,
            jobs,
            pending_rbus,
            LauncherSpec {
                elf_path: "/bin/browser-tab.elf",
                args: &args,
                grants: &grants,
                admin_rbus: false,
                expires_tick: None,
            },
        ) {
            bind_app_firewall_role(rbus, pid, "browser");
        }
    }

    /// Routes default browser launch requests to Linux App-Domain Firefox when available
    /// and permitted by policy, with automatic offline fallback to `/bin/browser-tab.elf`.
    pub(in super::super) fn launch_default_browser_app(
        me: u64,
        vfs: &mut VfsStack,
        rbus: &mut RBusStack,
        jobs: &mut Vec<TrackedJob>,
        pending_rbus: &[PendingRBusChild],
        force_fallback: bool,
        explicit_url: Option<&str>,
    ) {
        let home_text = if explicit_url.is_none() {
            vfs.client
                .read_to_vec(BROWSER_HOME_PATH)
                .ok()
                .and_then(|raw| String::from_utf8(raw).ok())
        } else {
            None
        };
        let url = resolve_browser_home_url(explicit_url, home_text.as_deref());
        let status = query_apps_status(rbus);
        let bundle_present = vfs.client.stat(LINUX_APP_BUNDLE_BZIMAGE).is_ok();
        let route = choose_browser_route(
            &status.default_browser,
            status.linux_running,
            status.firefox_available,
            bundle_present,
            force_fallback,
        );
        if route == BrowserRoute::LinuxFirefox {
            let vm_ready = status.linux_running
                || ensure_linux_app_domain_running(me, vfs, rbus, jobs, pending_rbus);
            if vm_ready {
                let launch_req = build_firefox_launch_request(&url);
                if rbus
                    .client
                    .call(&launch_req)
                    .is_ok_and(|resp| resp.status.is_ok())
                {
                    return;
                }
            }
            notify_desktop_toast(
                rbus,
                "Firefox Unavailable",
                "Linux App-Domain unavailable; opening Lite Browser fallback",
            );
        }
        launch_browser_tab_native(me, vfs, rbus, jobs, pending_rbus, &url);
    }

    /// Once per desktop session (when unlocked), lazily pre-boots `/bin/app-vm-srv.elf`
    /// if the offline Linux App-Domain bundle exists so Firefox opens instantaneously.
    pub(in super::super) fn autostart_linux(
        me: u64,
        vfs: &mut VfsStack,
        rbus: &mut RBusStack,
        jobs: &mut Vec<TrackedJob>,
        pending_rbus: &[PendingRBusChild],
        desktop_session: &mut DesktopSessionState,
    ) {
        if desktop_session.app_domain_autostarted || desktop_session.login_gate_active {
            return;
        }
        desktop_session.app_domain_autostarted = true;
        let _ = ensure_linux_app_domain_running(me, vfs, rbus, jobs, pending_rbus);
    }

    /// Lazily starts `/bin/app-vm-srv.elf` when another client (e.g., Spotlight or `shell`)
    /// queues an `apps.launch` command while the Linux App-Domain bundle is installed.
    ///
    /// Zero RBus calls or audit entries occur when the bundle is absent or `app-vm-srv` is
    /// already running.
    pub(in super::super) fn poll_pending(
        me: u64,
        vfs: &mut VfsStack,
        rbus: &mut RBusStack,
        jobs: &mut Vec<TrackedJob>,
        pending_rbus: &[PendingRBusChild],
        desktop_session: &mut DesktopSessionState,
    ) {
        if desktop_session.login_gate_active || is_app_vm_job_live(jobs, rbus) {
            return;
        }
        let now = runtime::clock();
        if desktop_session.last_app_domain_poll_tick != 0
            && now.saturating_sub(desktop_session.last_app_domain_poll_tick)
                < APP_DOMAIN_PENDING_POLL_TICKS
        {
            return;
        }
        desktop_session.last_app_domain_poll_tick = now;
        if !has_linux_app_bundle(vfs) {
            return;
        }
        let status = query_apps_status(rbus);
        if status.pending_count > 0 && status.linux_enabled {
            let _ = ensure_linux_app_domain_running(me, vfs, rbus, jobs, pending_rbus);
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub(super) use guest::{autostart_linux, launch_default_browser_app, poll_pending};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn choose_browser_route_covers_every_policy_and_availability_row() {
        // Explicit force_fallback always overrides everything.
        for default_browser in ["auto", "firefox", "browser-tab", "unknown"] {
            for linux_running in [false, true] {
                for firefox_available in [false, true] {
                    for bundle_present in [false, true] {
                        assert_eq!(
                            choose_browser_route(
                                default_browser,
                                linux_running,
                                firefox_available,
                                bundle_present,
                                true,
                            ),
                            BrowserRoute::NativeFallback
                        );
                    }
                }
            }
        }

        // Explicit "browser-tab" always stays on native fallback.
        for linux_running in [false, true] {
            for firefox_available in [false, true] {
                for bundle_present in [false, true] {
                    assert_eq!(
                        choose_browser_route(
                            "browser-tab",
                            linux_running,
                            firefox_available,
                            bundle_present,
                            false,
                        ),
                        BrowserRoute::NativeFallback
                    );
                }
            }
        }

        // "auto" and "firefox" select LinuxFirefox iff (linux_running && firefox_available) || bundle_present.
        let matrix = [
            (false, false, false, BrowserRoute::NativeFallback),
            (true, false, false, BrowserRoute::NativeFallback),
            (false, true, false, BrowserRoute::NativeFallback),
            (true, true, false, BrowserRoute::LinuxFirefox),
            (false, false, true, BrowserRoute::LinuxFirefox),
            (true, false, true, BrowserRoute::LinuxFirefox),
            (false, true, true, BrowserRoute::LinuxFirefox),
            (true, true, true, BrowserRoute::LinuxFirefox),
        ];
        for default_browser in ["auto", "firefox", " auto ", " firefox "] {
            for &(linux_running, firefox_available, bundle_present, expected) in &matrix {
                assert_eq!(
                    choose_browser_route(
                        default_browser,
                        linux_running,
                        firefox_available,
                        bundle_present,
                        false,
                    ),
                    expected,
                    "browser={default_browser} running={linux_running} ff={firefox_available} bundle={bundle_present}"
                );
            }
        }

        // Unrecognized default_browser fails safely to NativeFallback.
        assert_eq!(
            choose_browser_route("", true, true, true, false),
            BrowserRoute::NativeFallback
        );
        assert_eq!(
            choose_browser_route("chromium", true, true, true, false),
            BrowserRoute::NativeFallback
        );
    }

    #[test]
    fn sanitize_and_resolve_browser_urls_enforce_allowlist_and_reject_injections() {
        for valid in [
            "https://rusticos.dev/docs?a=1&b=2#top",
            "http://10.0.2.2:8080/index.html",
            "https://fixture.rustic.test:8443/w1",
            "about:home",
            "about:blank",
            "/home/alice/bookmarks.html",
            "  https://example.org  ",
        ] {
            assert_eq!(
                sanitize_browser_url(valid).as_deref(),
                Some(valid.trim()),
                "expected valid URL: {valid}"
            );
        }

        let oversized = format!("https://example.com/{}", "a".repeat(MAX_BROWSER_URL_BYTES));
        for invalid in [
            "",
            "   ",
            "http://",
            "https://",
            "https:///leading-slash",
            "about:",
            "about:home;id",
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "file:///etc/shadow",
            "/etc/passwd",
            "/vault/secret.txt",
            "/home/",
            "/home/alice/../../etc/shadow",
            "/home/alice\\evil.html",
            "https://example.com/with space",
            "https://example.com/\n--new-tab",
            "https://example.com/\x7fbad",
            &oversized,
        ] {
            assert_eq!(
                sanitize_browser_url(invalid),
                None,
                "expected rejected URL: {invalid}"
            );
        }

        assert_eq!(
            resolve_browser_home_url(
                Some("https://rust-lang.org"),
                Some("https://ignored.example")
            ),
            "https://rust-lang.org"
        );
        assert_eq!(
            resolve_browser_home_url(
                Some("javascript:alert(1)"),
                Some("\n  https://rusticos.dev \n# comment\n")
            ),
            "https://rusticos.dev"
        );
        assert_eq!(
            resolve_browser_home_url(None, Some("file:///etc/shadow\n")),
            DEFAULT_BROWSER_URL
        );
        assert_eq!(resolve_browser_home_url(None, None), DEFAULT_BROWSER_URL);
    }

    #[test]
    fn app_vm_and_browser_tab_launch_argument_formatting_is_strict() {
        assert_eq!(normalize_app_vm_home("/home/alice"), "/home/alice");
        assert_eq!(normalize_app_vm_home("/home/alice/"), "/home/alice");
        assert_eq!(
            normalize_app_vm_home("/home/user_1-a.b"),
            "/home/user_1-a.b"
        );
        for bad_home in [
            "",
            "/",
            "/home",
            "/vault",
            "/etc/passwd",
            "/home/alice/sub",
            "/home/..",
            "/home/.",
            "/home/alice/../bob",
            "/home/a\\b",
            "/home/a b",
        ] {
            assert_eq!(
                normalize_app_vm_home(bad_home),
                DEFAULT_APP_VM_HOME,
                "invalid home should fall back: {bad_home}"
            );
        }

        assert_eq!(
            format_app_vm_args("/home/alice", "linux", 1024, 9),
            "home=/home/alice domain=linux ram_mib=1024 vfs_ep=9"
        );
        assert_eq!(
            format_app_vm_args("/vault", "windows", 32, 42),
            "home=/home/rustic domain=windows ram_mib=256 vfs_ep=42"
        );
        assert_eq!(
            format_app_vm_args("/home/bob", "bsd", 99_999, 7),
            "home=/home/bob domain=linux ram_mib=4096 vfs_ep=7"
        );

        assert_eq!(
            format_browser_tab_args("https://fixture.rustic.test:8443/w1"),
            "mode=interactive max_events=0 timeout_ticks=0 win_x=650 win_y=40 win_w=584 win_h=680 ip=10.0.2.2 url=https://fixture.rustic.test:8443/w1"
        );
        assert_eq!(
            format_browser_tab_args("https://rusticos.dev"),
            "mode=interactive max_events=0 timeout_ticks=0 win_x=650 win_y=40 win_w=584 win_h=680 url=https://rusticos.dev"
        );
        assert_eq!(
            format_browser_tab_args("javascript:alert(1)"),
            "mode=interactive max_events=0 timeout_ticks=0 win_x=650 win_y=40 win_w=584 win_h=680 url=about:home"
        );
    }

    #[test]
    fn app_vm_grants_vm_grant_opcode_and_rbus_builders_match_least_privilege_contract() {
        assert_eq!(VM_GRANT_ABI_OP, 23);
        assert_eq!(APP_VM_SRV_ELF_PATH, "/bin/app-vm-srv.elf");
        assert_eq!(APP_VM_JOB_NAME, "app-vm-srv");
        assert_eq!(LINUX_APP_BUNDLE_BZIMAGE, "/var/pkg/app-domain/bzImage");
        assert_eq!(BROWSER_HOME_PATH, "/etc/browser/home.txt");

        let status_req = build_apps_status_request();
        assert_eq!(status_req.service, "apps");
        assert_eq!(status_req.action, "status");
        assert_eq!(status_req.resource, "service:apps");
        assert!(status_req.args.is_empty());

        let grants = app_vm_srv_grants("/home/alice");
        assert_eq!(grants.len(), 6);
        let expected = [
            (
                ResourceScope::Service(String::from("ui")),
                ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ),
            (
                ResourceScope::Service(String::from("apps")),
                ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN,
            ),
            (
                ResourceScope::Service(String::from("audio")),
                ActionMask::READ | ActionMask::WRITE,
            ),
            (
                ResourceScope::Service(String::from("session")),
                ActionMask::READ,
            ),
            (
                ResourceScope::Workspace(String::from("/home/alice")),
                ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ),
            (
                ResourceScope::Workspace(String::from(APP_DOMAIN_BUNDLE_SCOPE)),
                ActionMask::READ,
            ),
        ];
        for (idx, (scope, mask)) in expected.iter().enumerate() {
            assert_eq!(&grants[idx].0, scope);
            assert_eq!(grants[idx].1, *mask);
            assert_eq!(grants[idx].2, ConfirmationPolicy::None);
        }
        // Must never grant vault, keyring, net, or sys authority.
        for (scope, _, _) in &grants {
            assert_ne!(scope, &ResourceScope::Workspace(String::from("/vault")));
            assert_ne!(scope, &ResourceScope::Service(String::from("net")));
            assert_ne!(scope, &ResourceScope::Service(String::from("sys")));
            assert_ne!(scope, &ResourceScope::Service(String::from("keyring")));
        }

        let launch_req = build_firefox_launch_request("https://rusticos.dev");
        assert_eq!(launch_req.service, "apps");
        assert_eq!(launch_req.action, "launch");
        assert_eq!(launch_req.resource, "service:apps");
        assert_eq!(
            launch_req.arg("app_id").and_then(Value::as_str),
            Some("firefox")
        );
        assert_eq!(
            launch_req.arg("domain").and_then(Value::as_str),
            Some("linux")
        );
        assert_eq!(
            launch_req.arg("url").and_then(Value::as_str),
            Some("https://rusticos.dev")
        );

        let sanitized_launch = build_firefox_launch_request("file:///etc/shadow");
        assert_eq!(
            sanitized_launch.arg("url").and_then(Value::as_str),
            Some(DEFAULT_BROWSER_URL)
        );

        let status_payload = Value::Map(vec![
            (
                String::from("default_browser"),
                Value::Str(String::from("firefox")),
            ),
            (String::from("linux_running"), Value::Bool(true)),
            (String::from("firefox_available"), Value::Bool(true)),
            (String::from("bundle_present"), Value::Bool(true)),
            (String::from("linux_enabled"), Value::Bool(true)),
            (String::from("ram_mib"), Value::U64(2048)),
            (String::from("pending_count"), Value::U64(3)),
        ]);
        let parsed = AppsStatusSnapshot::from_payload(&status_payload);
        assert_eq!(parsed.default_browser, "firefox");
        assert!(parsed.linux_running && parsed.firefox_available && parsed.bundle_present);
        assert!(parsed.linux_enabled);
        assert_eq!(parsed.ram_mib, 2048);
        assert_eq!(parsed.pending_count, 3);
    }
}
