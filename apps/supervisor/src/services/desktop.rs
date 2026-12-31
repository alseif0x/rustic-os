// SPDX-License-Identifier: Apache-2.0
//! Desktop session management, autostart, system control polling, and GUI launch loop.

use alloc::{format, string::String, vec, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};

use crate::control::{ServiceEndpoints, ShutdownAction};
use rustic_sdk::{
    abi::runtime as abi,
    rbus::{CallRequest, DEFAULT_BOOT_GEN, SubjectId, Value},
    runtime,
};

use super::*;

use super::child_binding::ChildBinding;
use super::launchers::*;
use super::ssh_ctl::{SshDaemonState, poll_ssh_control};
use super::telemetry::{
    driver_short_name, parse_requested_disk_driver, poll_driver_watchdog, publish_live_telemetry,
    report_sys_progress, run_installer_process, update_taskbar_status,
};

pub(super) fn query_active_session(rbus: &mut RBusStack) -> (String, String, bool) {
    let req = CallRequest {
        service: String::from("session"),
        action: String::from("status"),
        resource: String::from("service:session"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let Ok(resp) = rbus.client.call(&req) else {
        return (String::from("user"), String::from("/home/user"), true);
    };
    if resp.status.is_err() {
        return (String::from("user"), String::from("/home/user"), true);
    }
    let user = resp
        .payload
        .get("user")
        .and_then(Value::as_str)
        .unwrap_or("user");
    let home = resp
        .payload
        .get("home")
        .and_then(Value::as_str)
        .unwrap_or("/home/user");
    let is_admin = resp
        .payload
        .get("is_admin")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    (String::from(user), String::from(home), is_admin)
}

pub(super) fn set_usb_mounted_status(rbus: &mut RBusStack, mounted: bool) {
    let req = CallRequest {
        service: String::from("sys"),
        action: String::from("set_usb_status"),
        resource: String::from("service:sys"),
        args: vec![(String::from("mounted"), Value::Bool(mounted))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let _ = rbus.client.call(&req);
}

/// Synchronizes `/apps/qjs.elf` availability with `rbus-broker` and spawns any pending
/// single-job QuickJS DOM bridge workers with ONLY `service:js` (`READ | WRITE`) authority.
pub(super) fn poll_and_spawn_js_workers(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    desktop_session: Option<&mut DesktopSessionState>,
) {
    const QJS_ELF_PATH: &str = "/apps/qjs.elf";
    let now = runtime::clock();
    let should_probe = match desktop_session.as_deref() {
        Some(ds) => match ds.js_worker_available {
            None => true,
            Some(false) => now.saturating_sub(ds.last_js_probe_tick) >= 100,
            Some(true) => false,
        },
        None => true,
    };
    let available = if should_probe {
        let present = vfs.client.stat(QJS_ELF_PATH).is_ok();
        let prev = desktop_session
            .as_deref()
            .and_then(|ds| ds.js_worker_available);
        if let Some(ds) = desktop_session {
            ds.js_worker_available = Some(present);
            ds.last_js_probe_tick = now;
        }
        if prev != Some(present) {
            let _ = rbus.client.call(&CallRequest {
                service: String::from("js"),
                action: String::from("set_worker_available"),
                resource: String::from("service:js"),
                args: vec![(String::from("available"), Value::Bool(present))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            });
        }
        present
    } else {
        desktop_session
            .as_deref()
            .and_then(|ds| ds.js_worker_available)
            .unwrap_or(false)
    };
    if !available {
        return;
    }

    let js_grants = [(
        ResourceScope::Service(String::from("js")),
        ActionMask::READ | ActionMask::WRITE,
        ConfirmationPolicy::None,
    )];
    for _ in 0..4 {
        let Ok(resp) = rbus.client.call(&CallRequest {
            service: String::from("js"),
            action: String::from("poll_spawn"),
            resource: String::from("service:js"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        }) else {
            break;
        };
        let job_id = resp
            .payload
            .get("job_id")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if job_id == 0 {
            break;
        }
        let child_args = format!("qjs --dom-bridge {job_id}");
        if spawn_bound_launcher_elf(
            me,
            vfs,
            rbus,
            jobs,
            pending_rbus,
            LauncherSpec {
                elf_path: QJS_ELF_PATH,
                args: &child_args,
                grants: &js_grants,
                admin_rbus: false,
                expires_tick: None,
            },
            Some(ChildBinding::JsWorker { job_id }),
        )
        .is_none()
        {
            fail_js_job(rbus, job_id, "worker_spawn_failed");
        }
    }
}

fn fail_js_job(rbus: &mut RBusStack, job_id: u64, reason: &str) {
    let _ = rbus.client.call(&CallRequest {
        service: String::from("js"),
        action: String::from("complete_job"),
        resource: String::from("service:js"),
        args: vec![
            (String::from("job_id"), Value::U64(job_id)),
            (
                String::from("result"),
                Value::Str(format!(r#"{{"ok":false,"error":"{reason}"}}"#)),
            ),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    });
}

fn close_pty_session(rbus: &mut RBusStack, pty_id: u64, exit_code: u64) {
    let _ = rbus.client.call(&CallRequest {
        service: String::from("pty"),
        action: String::from("close"),
        resource: String::from("service:pty"),
        args: vec![
            (String::from("pty_id"), Value::U64(pty_id)),
            (String::from("exit_code"), Value::U64(exit_code)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    });
}

pub(super) fn notify_desktop_toast(rbus: &mut RBusStack, title: &str, body: &str) {
    let req = CallRequest {
        service: String::from("ui"),
        action: String::from("notify"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("title"), Value::Str(String::from(title))),
            (String::from("body"), Value::Str(String::from(body))),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let _ = rbus.client.call(&req);
}

pub(super) fn eject_usb_drive(
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    desktop_session: &mut DesktopSessionState,
) {
    if vfs.usb_blk_pid.is_none() {
        notify_desktop_toast(rbus, "No USB Drive", "No removable USB drive is mounted");
        return;
    }
    match vfs.client.unmount("/mnt/usb") {
        Ok(()) => {
            vfs.usb_blk_pid = None;
            set_usb_mounted_status(rbus, false);
            update_taskbar_status(rbus, desktop_session, true);
            notify_desktop_toast(
                rbus,
                "USB Drive Ejected",
                "Safe to remove /mnt/usb (FAT32 synced)",
            );
        }
        Err(rustic_sdk::vfs::VfsError::Busy) => {
            notify_desktop_toast(rbus, "USB Drive Busy", "Close open files in /mnt/usb first");
        }
        Err(_) => {
            notify_desktop_toast(rbus, "USB Eject Failed", "Could not unmount /mnt/usb");
        }
    }
}

pub(super) fn query_session_locked(rbus: &mut RBusStack) -> bool {
    let req = CallRequest {
        service: String::from("session"),
        action: String::from("status"),
        resource: String::from("service:session"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    rbus.client
        .call(&req)
        .ok()
        .and_then(|r| r.payload.get("locked").and_then(Value::as_bool))
        .unwrap_or(false)
}

fn launch_demo3d_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
) {
    if vfs.client.stat("/bin/demo3d.elf").is_err() {
        notify_desktop_toast(
            rbus,
            "3D Demo Unavailable",
            "/bin/demo3d.elf is not installed",
        );
        return;
    }
    let grants = [(
        ResourceScope::Service(String::from("ui")),
        ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
        ConfirmationPolicy::None,
    )];
    let _ = spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/demo3d.elf",
            args: "win_x=140 win_y=72 win_w=380 win_h=330",
            grants: &grants,
            admin_rbus: false,
            expires_tick: None,
        },
    );
}

#[allow(clippy::too_many_arguments)]
fn dispatch_desktop_launch(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    desktop_session: &mut DesktopSessionState,
    app: &str,
) {
    if super::app_lifecycle::try_focus_or_debounce_existing(rbus, jobs, desktop_session, app) {
        return;
    }
    match app {
        "install-gui" => {
            let (_, _, is_admin) = query_active_session(rbus);
            if !is_admin {
                notify_desktop_toast(
                    rbus,
                    "Admin Required",
                    "Install RusticOS requires admin role",
                );
            } else if vfs.client.stat("/bin/install-gui.elf").is_err() {
                notify_desktop_toast(
                    rbus,
                    "Installer Unavailable",
                    "RusticOS is already installed (no /bin/install-gui.elf)",
                );
            } else {
                launch_install_gui_app(me, vfs, rbus, jobs, pending_rbus);
            }
        }
        "demo3d" => launch_demo3d_app(me, vfs, rbus, jobs, pending_rbus),
        other => {
            dispatch_desktop_app_launch(me, vfs, rbus, jobs, pending_rbus, desktop_session, other)
        }
    }
}

pub(super) fn launch_autostart_entries(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    apps: &[String],
    notify: Option<&str>,
) {
    for app in apps {
        match app.as_str() {
            "install-gui" => launch_install_gui_app(me, vfs, rbus, jobs, pending_rbus),
            "demo3d" => launch_demo3d_app(me, vfs, rbus, jobs, pending_rbus),
            "terminal" => launch_terminal_app(
                me,
                vfs,
                rbus,
                jobs,
                pending_rbus,
                "win_x=28 win_y=48 win_w=600 win_h=324",
            ),
            "files" => launch_files_app(
                me,
                vfs,
                rbus,
                jobs,
                pending_rbus,
                "win_x=28 win_y=386 win_w=600 win_h=332",
            ),
            "notes" => launch_notes_window(rbus),
            _ => {}
        }
    }
    if let Some(msg) = notify
        && !msg.is_empty()
    {
        let req = CallRequest {
            service: String::from("ui"),
            action: String::from("notify"),
            resource: String::from("service:ui"),
            args: vec![
                (String::from("title"), Value::Str(String::from("RusticOS"))),
                (String::from("body"), Value::Str(String::from(msg))),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let _ = rbus.client.call(&req);
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn poll_sys_control(
    me: u64,
    shell_pid: u64,
    shell_channel_token: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    net: &mut Option<NetStack>,
    usb_storage: &mut Option<UsbStorageHandle>,
    driver_vm: &mut Option<driver_vm::DriverVmHandle>,
    audio_drv_pid: &mut Option<u64>,
    audio_drv_id: &mut Option<u64>,
    services: &mut ServiceEndpoints,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    desktop_session: &mut DesktopSessionState,
    ssh_state: &mut SshDaemonState,
) -> Option<ShutdownAction> {
    poll_ssh_control(me, vfs, rbus, jobs, pending_rbus, ssh_state);
    let req = CallRequest {
        service: String::from("sys"),
        action: String::from("poll_control"),
        resource: String::from("service:sys"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let Ok(resp) = rbus.client.call(&req) else {
        return None;
    };
    poll_and_spawn_js_workers(me, vfs, rbus, jobs, pending_rbus, Some(desktop_session));
    app_domain::poll_pending(me, vfs, rbus, jobs, pending_rbus, desktop_session);
    if resp.status.is_err() {
        return None;
    }
    if let Some(power) = resp.payload.get("power_action").and_then(Value::as_str) {
        if power == "reboot" {
            return Some(ShutdownAction::Reboot);
        }
        if power == "poweroff" {
            return Some(ShutdownAction::PowerOff);
        }
    }
    if let Some(mode_str) = resp.payload.get("power_mode").and_then(Value::as_str)
        && !mode_str.is_empty()
    {
        let mode_code = match mode_str {
            "powersave" => Some(("powersave", 1u64)),
            "performance" => Some(("performance", 2u64)),
            "balanced" => Some(("balanced", 0u64)),
            _ => None,
        };
        if let Some((canon, code)) = mode_code {
            desktop_session.power_profile = canon;
            let _ = runtime::control([abi::POWER_CONTROL, 1, code, 0, 0, 0, 0, 0]);
            publish_power_telemetry(rbus, desktop_session, true);
        }
    }
    if let Some(pct) = resp
        .payload
        .get("backlight_pct")
        .and_then(Value::as_u64)
        .filter(|v| (15..=100).contains(v))
    {
        let _ = runtime::control([abi::POWER_CONTROL, 3, pct, 0, 0, 0, 0, 0]);
        publish_power_telemetry(rbus, desktop_session, true);
    }
    if let Some(sess_ev) = resp.payload.get("session_event").and_then(Value::as_str) {
        if sess_ev == "login_ok" {
            desktop_session.login_gui_pid = None;
            if desktop_session.login_gate_active {
                desktop_session.login_gate_active = false;
                let deferred_apps = core::mem::take(&mut desktop_session.deferred_apps);
                let deferred_notify = desktop_session.deferred_notify.take();
                launch_autostart_entries(
                    me,
                    vfs,
                    rbus,
                    jobs,
                    pending_rbus,
                    &deferred_apps,
                    deferred_notify.as_deref(),
                );
            }
            app_domain::autostart_linux(me, vfs, rbus, jobs, pending_rbus, desktop_session);
            update_taskbar_status(rbus, desktop_session, true);
        } else if sess_ev == "logout" {
            super::app_lifecycle::terminate_user_desktop_jobs(jobs, rbus, desktop_session, None);
            desktop_session.app_domain_autostarted = false;
            desktop_session.login_gui_pid = None;
            desktop_session.login_gate_active = true;
            launch_login_gui_app(me, vfs, rbus, jobs, pending_rbus, desktop_session, "login");
            update_taskbar_status(rbus, desktop_session, true);
        }
    }
    if resp.payload.get("eject_usb").and_then(Value::as_bool) == Some(true) {
        eject_usb_drive(vfs, rbus, desktop_session);
    }
    if let Some(kill_pid) = resp.payload.get("kill_pid").and_then(Value::as_u64)
        && kill_pid > 0
        && let Some(pos) = jobs.iter().position(|j| j.pid == kill_pid)
        && !matches!(jobs[pos].name.as_str(), "login-gui" | "sysmon")
    {
        let killed_name = jobs[pos].name.clone();
        close_windows_for_pid(rbus, kill_pid);
        let _ = rbus
            .client
            .revoke_subject(SubjectId::new(DEFAULT_BOOT_GEN, kill_pid));
        kill_and_reap(kill_pid);
        jobs.swap_remove(pos);
        publish_live_telemetry(rbus, jobs, desktop_session, true);
        notify_desktop_toast(
            rbus,
            "Process Terminated",
            &format!("Ended {killed_name} (PID {kill_pid})"),
        );
    }
    if let Some(restart_drv) = resp.payload.get("restart_driver").and_then(Value::as_str)
        && !restart_drv.is_empty()
    {
        if restart_drv == "audio"
            && *audio_drv_id != Some(abi::XHCI_DRV)
            && *audio_drv_id != Some(abi::DRIVER_VM_SRV)
            && let Some(pid) = *audio_drv_pid
        {
            let _ = runtime::control([abi::KILL, pid, 0, 0, 0, 0, 0, 0]);
        } else if restart_drv == "net"
            && let Some(ns) = net.as_ref()
            && ns.net_drv_id != abi::XHCI_DRV
            && ns.net_drv_id != abi::DRIVER_VM_SRV
        {
            let _ = runtime::control([abi::KILL, ns.net_drv_pid, 0, 0, 0, 0, 0, 0]);
        }
        poll_driver_watchdog(
            me,
            Some(vfs),
            Some(rbus),
            net,
            usb_storage,
            driver_vm,
            audio_drv_pid,
            audio_drv_id,
            services,
            jobs,
            desktop_session,
            services.compositor_pid != 0,
        );
    }
    if let Some(open_path) = resp.payload.get("open_path").and_then(Value::as_str)
        && !open_path.is_empty()
        && !desktop_session.login_gate_active
        && !query_session_locked(rbus)
    {
        if open_path.ends_with(".rpkg") {
            if !super::app_lifecycle::try_focus_or_debounce_existing(
                rbus,
                jobs,
                desktop_session,
                "store",
            ) {
                let arg = format!("pkg={open_path}");
                launch_store_app(me, vfs, rbus, jobs, pending_rbus, &arg);
            }
        } else if open_path.ends_with(".wasm") {
            launch_wasm_ui_app(me, vfs, rbus, jobs, pending_rbus, open_path);
            publish_live_telemetry(rbus, jobs, desktop_session, true);
        } else if open_path.ends_with(".elf") {
            launch_user_elf_ui_app(me, vfs, rbus, jobs, pending_rbus, open_path);
            publish_live_telemetry(rbus, jobs, desktop_session, true);
        } else if app_domain::is_windows_executable_path(open_path) {
            app_domain::launch_windows_executable(me, vfs, rbus, jobs, pending_rbus, open_path);
            publish_live_telemetry(rbus, jobs, desktop_session, true);
        } else if app_domain::is_linux_desktop_path(open_path) {
            app_domain::launch_linux_desktop_file(me, vfs, rbus, jobs, pending_rbus, open_path);
            publish_live_telemetry(rbus, jobs, desktop_session, true);
        } else if mac_app_domain::is_macos_bundle_path(open_path) {
            mac_app_domain::launch_macos_bundle(me, vfs, rbus, jobs, pending_rbus, open_path);
            publish_live_telemetry(rbus, jobs, desktop_session, true);
        } else if android_app_domain::is_android_package_path(open_path) {
            android_app_domain::launch_android_package(
                me,
                vfs,
                rbus,
                jobs,
                pending_rbus,
                open_path,
            );
            publish_live_telemetry(rbus, jobs, desktop_session, true);
        } else if ios_app_domain::is_ios_package_path(open_path) {
            ios_app_domain::launch_ios_package(me, vfs, rbus, jobs, pending_rbus, open_path);
            publish_live_telemetry(rbus, jobs, desktop_session, true);
        } else if is_viewer_media_path(open_path) {
            launch_viewer_app(me, vfs, rbus, jobs, pending_rbus, open_path);
            publish_live_telemetry(rbus, jobs, desktop_session, true);
        } else if !super::app_lifecycle::try_focus_or_debounce_existing(
            rbus,
            jobs,
            desktop_session,
            "editor",
        ) {
            launch_editor_gui_app(me, vfs, rbus, jobs, pending_rbus, Some(open_path));
        }
    }
    if let Some(launch_app) = resp.payload.get("launch_app").and_then(Value::as_str)
        && !launch_app.is_empty()
        && !desktop_session.login_gate_active
        && !query_session_locked(rbus)
    {
        dispatch_desktop_launch(
            me,
            vfs,
            rbus,
            jobs,
            pending_rbus,
            desktop_session,
            launch_app,
        );
        publish_live_telemetry(rbus, jobs, desktop_session, true);
    }
    if let Some(pty_id) = resp.payload.get("pty_spawn_id").and_then(Value::as_u64)
        && pty_id > 0
    {
        let pty_elf = resp
            .payload
            .get("pty_spawn_elf")
            .and_then(Value::as_str)
            .unwrap_or("");
        let locked = desktop_session.login_gate_active || query_session_locked(rbus);
        if pty_elf != "/bin/edit.elf" || locked {
            close_pty_session(rbus, pty_id, 1);
        } else {
            let pty_args = resp
                .payload
                .get("pty_spawn_args")
                .and_then(Value::as_str)
                .unwrap_or("");
            let cols = resp
                .payload
                .get("pty_spawn_cols")
                .and_then(Value::as_u64)
                .unwrap_or(80);
            let rows = resp
                .payload
                .get("pty_spawn_rows")
                .and_then(Value::as_u64)
                .unwrap_or(24);
            let child_args = format!("pty={pty_id} cols={cols} rows={rows} path={pty_args}");
            let grants = [
                (
                    ResourceScope::Service(String::from("pty")),
                    ActionMask::READ | ActionMask::WRITE | ActionMask::DELETE,
                    ConfirmationPolicy::None,
                ),
                (
                    // The broker checked that the terminal holds these rights on this very file.
                    ResourceScope::Workspace(String::from(pty_args)),
                    ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
                    ConfirmationPolicy::None,
                ),
            ];
            if spawn_bound_launcher_elf(
                me,
                vfs,
                rbus,
                jobs,
                pending_rbus,
                LauncherSpec {
                    elf_path: "/bin/edit.elf",
                    args: &child_args,
                    grants: &grants,
                    admin_rbus: false,
                    expires_tick: None,
                },
                Some(ChildBinding::PtySlave { pty_id }),
            )
            .is_none()
            {
                close_pty_session(rbus, pty_id, 1);
            }
            publish_live_telemetry(rbus, jobs, desktop_session, true);
        }
    }
    if resp.payload.get("has_install").and_then(Value::as_bool) == Some(true)
        && let Some(plan) = resp.payload.get("plan").and_then(Value::as_str)
    {
        let _ = vfs.client.unlink("/tmp/install-progress.txt");
        let _ = vfs
            .client
            .write_all("/tmp/install-plan.cfg", plan.as_bytes(), false);
        let requested_driver = parse_requested_disk_driver(plan);
        report_sys_progress(rbus, "running", 10, "Preparing target disk installation...");
        let mut shell_dead = false;
        let result = run_installer_process(
            me,
            shell_pid,
            shell_channel_token,
            vfs,
            Some(rbus),
            requested_driver,
            driver_vm.as_mut(),
            false,
            &mut shell_dead,
        );
        // Immediately wipe in-RAM plan file so optional vault passphrase never lingers in TmpFs.
        let _ = vfs.client.unlink("/tmp/install-plan.cfg");
        let _ = vfs.client.unlink("/tmp/install-progress.txt");
        match result {
            Ok(out) if out.exit_code == 0 => {
                let mib = (out.target_sectors * 512) / (1024 * 1024);
                let msg = format!(
                    "Installed to {} ({mib} MiB) — GPT, FAT32 EFI A/B & RusticFS verified!",
                    driver_short_name(out.target_driver)
                );
                report_sys_progress(rbus, "done", 100, &msg);
            }
            Ok(out) => {
                let msg = format!("Installer exited with code {}", out.exit_code);
                report_sys_progress(rbus, "failed", 0, &msg);
            }
            Err(_) => {
                report_sys_progress(
                    rbus,
                    "failed",
                    0,
                    "Failed to launch /bin/installer.elf or open target disk",
                );
            }
        }
        if shell_dead {
            return Some(ShutdownAction::Exit);
        }
    }
    None
}

pub(super) fn restore_persisted_system_settings(vfs: &mut VfsStack, rbus: &mut RBusStack) {
    if let Ok(raw) = vfs.client.read_to_vec("/etc/settings.cfg")
        && let Ok(text) = core::str::from_utf8(&raw)
    {
        for line in text.lines().map(str::trim) {
            if let Some(km) = line.strip_prefix("keymap=")
                && matches!(km, "us" | "es")
            {
                let req = CallRequest {
                    service: String::from("ui"),
                    action: String::from("keymap"),
                    resource: String::from("service:ui"),
                    args: vec![(String::from("layout"), Value::Str(String::from(km)))],
                    expected_version: None,
                    idempotency_key: None,
                    confirmed: false,
                };
                let _ = rbus.client.call(&req);
            } else if let Some(mode) = line.strip_prefix("theme=")
                && matches!(mode, "dark" | "light")
            {
                let req = CallRequest {
                    service: String::from("ui"),
                    action: String::from("theme"),
                    resource: String::from("service:ui"),
                    args: vec![(String::from("mode"), Value::Str(String::from(mode)))],
                    expected_version: None,
                    idempotency_key: None,
                    confirmed: false,
                };
                let _ = rbus.client.call(&req);
            }
        }
    }

    if let Ok(raw) = vfs.client.read_to_vec("/etc/net/config.cfg")
        && let Ok(text) = core::str::from_utf8(&raw)
    {
        let mut net_profile = "";
        let mut net_mode = "";
        let mut static_ip = "";
        let mut static_mask = "";
        let mut static_gw = "";
        let mut static_dns = "";
        let mut ntp_server = "";
        for line in text.lines().map(str::trim) {
            if let Some(v) = line.strip_prefix("profile=") {
                net_profile = v.trim();
            } else if let Some(v) = line.strip_prefix("mode=") {
                net_mode = v.trim();
            } else if let Some(v) = line.strip_prefix("ip=") {
                static_ip = v.trim();
            } else if let Some(v) = line.strip_prefix("netmask=") {
                static_mask = v.trim();
            } else if let Some(v) = line.strip_prefix("gateway=") {
                static_gw = v.trim();
            } else if let Some(v) = line.strip_prefix("dns=") {
                static_dns = v.trim();
            } else if let Some(v) = line.strip_prefix("ntp_server=") {
                ntp_server = v.trim();
            }
        }
        if net_mode == "static"
            && !static_ip.is_empty()
            && !static_mask.is_empty()
            && !static_gw.is_empty()
            && !static_dns.is_empty()
        {
            let mut args = vec![
                (String::from("ip"), Value::Str(String::from(static_ip))),
                (
                    String::from("netmask"),
                    Value::Str(String::from(static_mask)),
                ),
                (String::from("gateway"), Value::Str(String::from(static_gw))),
                (String::from("dns"), Value::Str(String::from(static_dns))),
            ];
            if !ntp_server.is_empty() {
                args.push((
                    String::from("ntp_server"),
                    Value::Str(String::from(ntp_server)),
                ));
            }
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("set_static"),
                resource: String::from("service:net"),
                args,
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let _ = rbus.client.call(&req);
        }
        let mapped_profile = match net_profile {
            "public_dhcp" | "public_web" => Some("public_web"),
            "strict" => Some("strict"),
            _ => None,
        };
        if let Some(prof) = mapped_profile {
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("set_profile"),
                resource: String::from("service:net"),
                args: vec![(String::from("profile"), Value::Str(String::from(prof)))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let _ = rbus.client.call(&req);
        }
        if matches!(net_profile, "public_dhcp" | "public_web")
            && vfs.client.stat("/etc/ssl/ca-bundle.pem").is_ok()
        {
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("load_trust"),
                resource: String::from("service:net"),
                args: vec![
                    (
                        String::from("ca_path"),
                        Value::Str(String::from("/etc/ssl/ca-bundle.pem")),
                    ),
                    (String::from("epoch_path"), Value::Str(String::from("rtc"))),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let _ = rbus.client.call(&req);
        }
        if !ntp_server.is_empty() && net_profile != "offline" {
            let allow_req = CallRequest {
                service: String::from("net"),
                action: String::from("allow_egress"),
                resource: String::from("service:net"),
                args: vec![
                    (String::from("protocol"), Value::Str(String::from("udp"))),
                    (String::from("port"), Value::U64(123)),
                    (String::from("ip"), Value::Str(String::from(ntp_server))),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let _ = rbus.client.call(&allow_req);
            let ntp_req = CallRequest {
                service: String::from("net"),
                action: String::from("ntp"),
                resource: String::from("service:net"),
                args: vec![(
                    String::from("server_ip"),
                    Value::Str(String::from(ntp_server)),
                )],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let _ = rbus.client.call(&ntp_req);
        }
    }
}

static OTA_AUTO_CONFIRM_DONE: AtomicBool = AtomicBool::new(false);

fn ota_conf_enables_auto_confirm(raw: &[u8]) -> bool {
    let Ok(text) = core::str::from_utf8(raw) else {
        return false;
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim() == "auto_confirm"
        {
            return v.trim() == "1";
        }
    }
    false
}

/// Automatically confirms pending A/B boot slot health once per clean desktop boot
/// when `/etc/pkg/ota.conf` explicitly enables `auto_confirm=1`.
fn maybe_auto_confirm_ota_health(vfs: &mut VfsStack, rbus: &mut RBusStack) {
    if OTA_AUTO_CONFIRM_DONE.swap(true, Ordering::AcqRel) {
        return;
    }
    let Ok(raw) = vfs.client.read_to_vec("/etc/pkg/ota.conf") else {
        return;
    };
    if !ota_conf_enables_auto_confirm(&raw) {
        return;
    }
    let Ok(resp) = rbus.client.call(&CallRequest {
        service: String::from("pkg"),
        action: String::from("slots"),
        resource: String::from("service:pkg"),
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
    let health_confirmed = resp
        .payload
        .get("health_confirmed")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let boot_pending = resp
        .payload
        .get("boot_pending_slot")
        .and_then(Value::as_str)
        .unwrap_or("-");
    if health_confirmed && !matches!(boot_pending, "A" | "B") {
        return;
    }
    if let Ok(confirm_resp) = rbus.client.call(&CallRequest {
        service: String::from("pkg"),
        action: String::from("health_confirm"),
        resource: String::from("service:pkg"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }) && confirm_resp.status.is_ok()
    {
        let slot = confirm_resp
            .payload
            .get("boot_active_slot")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                confirm_resp
                    .payload
                    .get("active_slot")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| {
                resp.payload
                    .get("boot_active_slot")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("A");
        let log_line = format!("RUSTIC OTA auto_health_confirm=1 slot={slot}\n");
        let _ = runtime::console_write(log_line.as_bytes());
        notify_desktop_toast(
            rbus,
            "System Update Confirmed",
            &format!("Slot {slot} verified healthy"),
        );
    }
}

pub(super) fn run_autostart(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    desktop_session: &mut DesktopSessionState,
) {
    restore_persisted_system_settings(vfs, rbus);
    maybe_auto_confirm_ota_health(vfs, rbus);
    let is_installed = vfs.client.stat("/etc/sys/installed.txt").is_ok();
    let mut require_login = is_installed;
    let mut apps = Vec::new();
    let mut notify: Option<String> = None;
    if let Ok(raw) = vfs.client.read_to_vec("/etc/sys/autostart.cfg")
        && let Ok(text) = core::str::from_utf8(&raw)
    {
        for line in text.lines().map(str::trim) {
            if line == "login=1" {
                require_login = true;
            } else if let Some(apps_csv) = line.strip_prefix("apps=") {
                for app in apps_csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    apps.push(String::from(app));
                }
            } else if let Some(msg) = line.strip_prefix("notify=")
                && !msg.is_empty()
            {
                notify = Some(String::from(msg));
            }
        }
    } else if !require_login {
        app_domain::autostart_linux(me, vfs, rbus, jobs, pending_rbus, desktop_session);
        update_taskbar_status(rbus, desktop_session, true);
        return;
    }

    // Fail closed: always require `login-gui` whenever `login=1` or an installed system is
    // detected, even if `/etc/shadow.cfg` is missing (Initial Admin Setup) or corrupt.
    if require_login {
        let lock_req = CallRequest {
            service: String::from("session"),
            action: String::from("lock"),
            resource: String::from("service:session"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let _ = rbus.client.call(&lock_req);
        desktop_session.deferred_apps = apps;
        desktop_session.deferred_notify = notify;
        desktop_session.login_gate_active = true;
        launch_login_gui_app(me, vfs, rbus, jobs, pending_rbus, desktop_session, "login");
    } else {
        launch_autostart_entries(me, vfs, rbus, jobs, pending_rbus, &apps, notify.as_deref());
        app_domain::autostart_linux(me, vfs, rbus, jobs, pending_rbus, desktop_session);
    }
    update_taskbar_status(rbus, desktop_session, true);
}

pub(super) fn poll_and_launch_gui_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    desktop_session: &mut DesktopSessionState,
) -> LaunchOutcome {
    let poll_req = CallRequest {
        service: String::from("ui"),
        action: String::from("poll_launch"),
        resource: String::from("service:ui"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let Ok(resp) = rbus.client.call(&poll_req) else {
        return LaunchOutcome::None;
    };
    if resp.status.is_err() || resp.payload.get("has_launch").and_then(Value::as_bool) != Some(true)
    {
        return LaunchOutcome::None;
    }
    let Some(app) = resp.payload.get("app").and_then(Value::as_str) else {
        return LaunchOutcome::None;
    };

    if app == "power" {
        return LaunchOutcome::Shutdown(ShutdownAction::PowerOff);
    }
    if app == "reboot" {
        return LaunchOutcome::Shutdown(ShutdownAction::Reboot);
    }
    if app == "lock" {
        let lock_req = CallRequest {
            service: String::from("session"),
            action: String::from("lock"),
            resource: String::from("service:session"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let _ = rbus.client.call(&lock_req);
        launch_login_gui_app(me, vfs, rbus, jobs, pending_rbus, desktop_session, "lock");
        update_taskbar_status(rbus, desktop_session, true);
        return LaunchOutcome::Handled;
    }

    // Never launch desktop apps from the taskbar while login or lock screen is active.
    if desktop_session.login_gate_active || query_session_locked(rbus) {
        launch_login_gui_app(
            me,
            vfs,
            rbus,
            jobs,
            pending_rbus,
            desktop_session,
            if desktop_session.login_gate_active {
                "login"
            } else {
                "lock"
            },
        );
        return LaunchOutcome::Handled;
    }

    match app {
        "keymap" => {
            // Control Center toggles `Desktop::keymap` in-place before emitting `"keymap"`;
            // read the active compositor keymap and persist it via `ui.keymap(layout=...)`
            // without toggling it back to the previous layout.
            let cur_req = CallRequest {
                service: String::from("ui"),
                action: String::from("keymap"),
                resource: String::from("service:ui"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let active = rbus
                .client
                .call(&cur_req)
                .ok()
                .and_then(|r| {
                    r.payload
                        .get("keymap")
                        .and_then(Value::as_str)
                        .map(String::from)
                })
                .unwrap_or_else(|| String::from("us"));
            let set_req = CallRequest {
                service: String::from("ui"),
                action: String::from("keymap"),
                resource: String::from("service:ui"),
                args: vec![(String::from("layout"), Value::Str(active))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let _ = rbus.client.call(&set_req);
            update_taskbar_status(rbus, desktop_session, true);
        }
        "volume" | "vol_up" | "vol_down" | "vol_mute" => {
            let cur_req = CallRequest {
                service: String::from("audio"),
                action: String::from("volume"),
                resource: String::from("service:audio"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let cur = rbus
                .client
                .call(&cur_req)
                .ok()
                .and_then(|r| r.payload.get("volume").and_then(Value::as_u64))
                .unwrap_or(80);
            let next = match app {
                "vol_up" => cur.saturating_add(10).min(100),
                "vol_down" => cur.saturating_sub(10),
                "vol_mute" => {
                    if cur == 0 {
                        if desktop_session.last_unmuted_volume > 0 {
                            desktop_session.last_unmuted_volume
                        } else {
                            80
                        }
                    } else {
                        desktop_session.last_unmuted_volume = cur;
                        0
                    }
                }
                _ => {
                    if cur >= 75 {
                        50
                    } else if cur >= 25 {
                        0
                    } else {
                        100
                    }
                }
            };
            if next > 0 {
                desktop_session.last_unmuted_volume = next;
            }
            let set_req = CallRequest {
                service: String::from("audio"),
                action: String::from("volume"),
                resource: String::from("service:audio"),
                args: vec![(String::from("level"), Value::U64(next))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let _ = rbus.client.call(&set_req);
            update_taskbar_status(rbus, desktop_session, true);
        }
        "screenshot" => {
            let shot_req = CallRequest {
                service: String::from("ui"),
                action: String::from("screenshot"),
                resource: String::from("service:ui"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let _ = rbus.client.call(&shot_req);
        }
        "eject_usb" => {
            eject_usb_drive(vfs, rbus, desktop_session);
        }
        "toggle_theme" => {
            let cur = rbus
                .client
                .call(&CallRequest {
                    service: String::from("session"),
                    action: String::from("status"),
                    resource: String::from("service:session"),
                    args: Vec::new(),
                    expected_version: None,
                    idempotency_key: None,
                    confirmed: false,
                })
                .ok()
                .and_then(|r| {
                    r.payload
                        .get("theme")
                        .and_then(Value::as_str)
                        .map(String::from)
                })
                .unwrap_or_else(|| String::from("dark"));
            let next = if cur == "light" { "dark" } else { "light" };
            let _ = rbus.client.call(&CallRequest {
                service: String::from("ui"),
                action: String::from("theme"),
                resource: String::from("service:ui"),
                args: vec![(String::from("mode"), Value::Str(String::from(next)))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            });
            update_taskbar_status(rbus, desktop_session, true);
        }
        "cow_snapshot" => {
            desktop_session.cow_snap_seq = desktop_session.cow_snap_seq.saturating_add(1);
            let snap_name = format!(
                "quick-{}-{}",
                desktop_session.cow_snap_seq,
                runtime::clock()
            );
            let snap_ok = rbus
                .client
                .call(&CallRequest {
                    service: String::from("snap"),
                    action: String::from("create"),
                    resource: String::from("/"),
                    args: vec![
                        (String::from("name"), Value::Str(snap_name.clone())),
                        (String::from("path"), Value::Str(String::from("/"))),
                    ],
                    expected_version: None,
                    idempotency_key: None,
                    confirmed: false,
                })
                .is_ok_and(|r| r.status.is_ok());
            let body = if snap_ok {
                format!("Created snapshot '{snap_name}'")
            } else {
                String::from("Snapshot creation failed")
            };
            notify_desktop_toast(rbus, "CoW Snapshot", &body);
        }
        "toggle_net" => {
            let cur_profile = rbus
                .client
                .call(&CallRequest {
                    service: String::from("net"),
                    action: String::from("info"),
                    resource: String::from("service:net"),
                    args: Vec::new(),
                    expected_version: None,
                    idempotency_key: None,
                    confirmed: false,
                })
                .ok()
                .filter(|r| r.status.is_ok())
                .and_then(|r| {
                    r.payload
                        .get("profile")
                        .and_then(Value::as_str)
                        .map(String::from)
                })
                .unwrap_or_else(|| String::from("offline"));
            let (next_profile, toast) = if cur_profile == "offline" {
                ("public_web", "Firewall: Public Web enabled")
            } else {
                ("offline", "Firewall: Offline (egress blocked)")
            };
            let ok = rbus
                .client
                .call(&CallRequest {
                    service: String::from("net"),
                    action: String::from("set_profile"),
                    resource: String::from("service:net"),
                    args: vec![(
                        String::from("profile"),
                        Value::Str(String::from(next_profile)),
                    )],
                    expected_version: None,
                    idempotency_key: None,
                    confirmed: false,
                })
                .is_ok_and(|r| r.status.is_ok());
            notify_desktop_toast(
                rbus,
                "Network",
                if ok {
                    toast
                } else {
                    "Network profile change failed"
                },
            );
            desktop_session.net_poll.invalidate();
            update_taskbar_status(rbus, desktop_session, true);
        }
        "toggle_bt" => {
            let bt_resp = rbus
                .client
                .call(&CallRequest {
                    service: String::from("net"),
                    action: String::from("bt_status"),
                    resource: String::from("service:net"),
                    args: Vec::new(),
                    expected_version: None,
                    idempotency_key: None,
                    confirmed: false,
                })
                .ok()
                .filter(|r| r.status.is_ok());
            let paired_addr = bt_resp
                .as_ref()
                .and_then(|r| r.payload.get("paired_addr").and_then(Value::as_str))
                .map(String::from)
                .unwrap_or_default();
            let paired_name = bt_resp
                .as_ref()
                .and_then(|r| r.payload.get("paired_name").and_then(Value::as_str))
                .map(String::from)
                .unwrap_or_default();
            let bt_enabled = bt_resp
                .as_ref()
                .and_then(|r| r.payload.get("enabled").and_then(Value::as_bool))
                .unwrap_or(false);
            if !paired_addr.is_empty() {
                let _ = rbus.client.call(&CallRequest {
                    service: String::from("net"),
                    action: String::from("bt_disconnect"),
                    resource: String::from("service:net"),
                    args: vec![(String::from("addr"), Value::Str(paired_addr.clone()))],
                    expected_version: None,
                    idempotency_key: None,
                    confirmed: false,
                });
                let label = if paired_name.is_empty() {
                    paired_addr.as_str()
                } else {
                    paired_name.as_str()
                };
                notify_desktop_toast(rbus, "Bluetooth", &format!("Disconnected '{label}'"));
            } else {
                notify_desktop_toast(
                    rbus,
                    "Bluetooth",
                    if bt_enabled {
                        "Opening Bluetooth Settings"
                    } else {
                        "Bluetooth standby — opening Settings"
                    },
                );
                dispatch_desktop_launch(
                    me,
                    vfs,
                    rbus,
                    jobs,
                    pending_rbus,
                    desktop_session,
                    "settings:bluetooth",
                );
            }
            desktop_session.net_poll.invalidate();
            update_taskbar_status(rbus, desktop_session, true);
        }
        "toggle_ssh" => {
            let ssh_enabled = rbus
                .client
                .call(&CallRequest {
                    service: String::from("ssh"),
                    action: String::from("status"),
                    resource: String::from("service:ssh"),
                    args: Vec::new(),
                    expected_version: None,
                    idempotency_key: None,
                    confirmed: false,
                })
                .ok()
                .filter(|r| r.status.is_ok())
                .is_some_and(|r| {
                    r.payload
                        .get("running")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                        || r.payload
                            .get("enabled")
                            .and_then(Value::as_bool)
                            .unwrap_or(false)
                });
            let active = ssh_enabled || jobs.iter().any(|j| j.name == "sshd");
            let (action, msg) = if active {
                ("disable", "SSH daemon stopping")
            } else {
                ("enable", "SSH daemon starting on port 22")
            };
            let _ = rbus.client.call(&CallRequest {
                service: String::from("ssh"),
                action: String::from(action),
                resource: String::from("service:ssh"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            });
            notify_desktop_toast(rbus, "SSH Server", msg);
        }
        s if s.starts_with("power_mode:") => {
            let raw = s.strip_prefix("power_mode:").unwrap_or("").trim();
            let mapped = match raw {
                "powersave" => Some(("powersave", 1u64)),
                "balanced" => Some(("balanced", 0u64)),
                "performance" => Some(("performance", 2u64)),
                _ => None,
            };
            if let Some((canon, code)) = mapped {
                desktop_session.power_profile = canon;
                let _ = runtime::control([abi::POWER_CONTROL, 1, code, 0, 0, 0, 0, 0]);
                publish_power_telemetry(rbus, desktop_session, true);
                desktop_session.power_profile = canon;
                notify_desktop_toast(rbus, "Power Profile", &format!("Power mode: {canon}"));
            }
        }
        s if s.starts_with("vol_set:") => {
            let raw = s.strip_prefix("vol_set:").unwrap_or("").trim();
            if let Ok(level) = raw.parse::<u64>() {
                let clamped = level.min(100);
                if clamped > 0 {
                    desktop_session.last_unmuted_volume = clamped;
                }
                let _ = rbus.client.call(&CallRequest {
                    service: String::from("audio"),
                    action: String::from("volume"),
                    resource: String::from("service:audio"),
                    args: vec![(String::from("level"), Value::U64(clamped))],
                    expected_version: None,
                    idempotency_key: None,
                    confirmed: false,
                });
                update_taskbar_status(rbus, desktop_session, true);
            }
        }
        other => dispatch_desktop_launch(me, vfs, rbus, jobs, pending_rbus, desktop_session, other),
    }
    publish_live_telemetry(rbus, jobs, desktop_session, true);
    LaunchOutcome::Handled
}
