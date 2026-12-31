// SPDX-License-Identifier: Apache-2.0
//! Least-privilege GUI application launchers, firewall role binding, and desktop dispatch.

use alloc::{format, string::String, vec, vec::Vec};

use rustic_sdk::{
    abi::runtime as abi,
    rbus::{
        ActionMask, AutonomyMode, CallRequest, ConfirmationPolicy, DEFAULT_BOOT_GEN,
        GrantIssuePayload, ResourceScope, SubjectId, Value,
    },
    runtime,
    vmo::{PAGE_SIZE, Vmo},
};

use super::*;

#[cfg(feature = "assistant")]
use super::assistant_launch::AssistantSessionSetup;
use super::child_binding::ChildBinding;
use super::desktop::{notify_desktop_toast, query_active_session};
use super::telemetry::publish_live_telemetry;

/// `service:sys` rights of the surfaces where a person starts programs (Files, Store and the
/// launcher). `EXEC` lets `sys.open_file` run executable content, so it is never issued to
/// the assistant or to MCP clients.
const LAUNCH_SURFACE_SYS: ActionMask = ActionMask::WRITE.union(ActionMask::EXEC);

pub(super) fn reap_launcher_jobs(
    jobs: &mut Vec<TrackedJob>,
    rbus: &mut Option<RBusStack>,
) -> Vec<(u64, String)> {
    let mut reaped = Vec::new();
    let mut idx = 0usize;
    while idx < jobs.len() {
        if jobs[idx].auto_reap && try_reap(jobs[idx].pid) {
            let job = jobs.swap_remove(idx);
            if let Some(broker) = rbus.as_mut() {
                close_windows_for_pid(broker, job.pid);
                let _ = broker
                    .client
                    .revoke_subject(SubjectId::new(DEFAULT_BOOT_GEN, job.pid));
            }
            reaped.push((job.pid, job.name));
        } else {
            idx += 1;
        }
    }
    reaped
}

pub(super) fn build_arg_vmo(args: &str) -> Option<(Option<Vmo>, usize)> {
    let bytes = args.as_bytes();
    if bytes.is_empty() {
        return Some((None, 0));
    }
    let pages = (bytes.len() as u64).div_ceil(PAGE_SIZE);
    let arg_vmo = Vmo::create(pages).ok()?;
    let mut mapping = arg_vmo.map(true).ok()?;
    let Some(dst) = mapping.as_mut_slice() else {
        let _ = mapping.unmap();
        return None;
    };
    if dst.len() < bytes.len() {
        let _ = mapping.unmap();
        return None;
    }
    dst[..bytes.len()].copy_from_slice(bytes);
    mapping.unmap().ok()?;
    Some((Some(arg_vmo), bytes.len()))
}

pub(super) fn spawn_launcher_elf(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    spec: LauncherSpec<'_>,
) -> Option<u64> {
    spawn_bound_launcher_elf(me, vfs, rbus, jobs, pending_rbus, spec, None)
}

/// Spawns like [`spawn_launcher_elf`] and gives the child `binding` before its first
/// instruction runs, so no other client can take its place.
pub(super) fn spawn_bound_launcher_elf(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    spec: LauncherSpec<'_>,
    binding: Option<ChildBinding>,
) -> Option<u64> {
    spawn_bound_launcher_elf_with_session(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        spec,
        binding,
        #[cfg(feature = "assistant")]
        None,
    )
}

/// Spawns a child ELF with optional pre-start `AgentSession` + egress setup, explicit grant TTL,
/// and optional broker role binding before its first instruction executes.
#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_bound_launcher_elf_with_session(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    spec: LauncherSpec<'_>,
    binding: Option<ChildBinding>,
    #[cfg(feature = "assistant")] agent_session: Option<&AssistantSessionSetup<'_>>,
) -> Option<u64> {
    if jobs.len() + pending_rbus.len() >= MAX_JOBS {
        return None;
    }
    let Ok((elf_vmo, elf_len)) = vfs.client.read_into_vmo(spec.elf_path) else {
        return None;
    };
    let Some((arg_vmo, arg_len)) = build_arg_vmo(spec.args) else {
        drop(elf_vmo);
        return None;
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
        drop(arg_vmo);
        drop(elf_vmo);
        return None;
    };
    let child_pid = spawned[0];
    drop(elf_vmo);

    let Ok(child_arg_vmo) = share_arg_vmo(me, child_pid, arg_vmo) else {
        kill_and_reap(child_pid);
        return None;
    };
    let child_rbus_ep = if spec.admin_rbus {
        let ep = connect_shell_rbus(rbus, child_pid);
        if ep == 0 {
            kill_and_reap(child_pid);
            return None;
        }
        ep
    } else {
        let Ok(ep) = connect_unprivileged_rbus(rbus, child_pid) else {
            kill_and_reap(child_pid);
            return None;
        };
        ep
    };

    let subject = SubjectId::new(DEFAULT_BOOT_GEN, child_pid);
    #[cfg(feature = "assistant")]
    let (opened_session_id, effective_expires_tick) = if let Some(setup) = agent_session {
        let Some((sid, session_grant_exp)) = setup.establish(rbus, child_pid) else {
            let _ = rbus.client.revoke_subject(subject);
            kill_and_reap(child_pid);
            return None;
        };
        let eff = Some(match spec.expires_tick {
            Some(req_exp) => req_exp.min(session_grant_exp),
            None => session_grant_exp,
        });
        (Some(sid), eff)
    } else {
        (None, spec.expires_tick)
    };
    #[cfg(not(feature = "assistant"))]
    let effective_expires_tick = spec.expires_tick;

    for (scope, actions, confirmation) in spec.grants {
        let payload = GrantIssuePayload {
            subject,
            scope: scope.clone(),
            actions: *actions,
            autonomy: AutonomyMode::Delegated,
            confirmation: *confirmation,
            expires_tick: effective_expires_tick,
            snapshot_name: None,
        };
        if rbus.client.grant_issue(&payload).is_err() {
            #[cfg(feature = "assistant")]
            if let Some(sid) = opened_session_id {
                AssistantSessionSetup::rollback(rbus, sid);
            }
            let _ = rbus.client.revoke_subject(subject);
            kill_and_reap(child_pid);
            return None;
        }
    }

    if let Some(binding) = binding
        && !binding.bind(rbus, child_pid)
    {
        #[cfg(feature = "assistant")]
        if let Some(sid) = opened_session_id {
            AssistantSessionSetup::rollback(rbus, sid);
        }
        let _ = rbus.client.revoke_subject(subject);
        kill_and_reap(child_pid);
        return None;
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
        #[cfg(feature = "assistant")]
        if let Some(sid) = opened_session_id {
            AssistantSessionSetup::rollback(rbus, sid);
        }
        let _ = rbus.client.revoke_subject(subject);
        kill_and_reap(child_pid);
        return None;
    }

    let job_name = spec
        .elf_path
        .rsplit('/')
        .next()
        .unwrap_or("app")
        .trim_end_matches(".elf");
    jobs.push(TrackedJob {
        pid: child_pid,
        auto_reap: true,
        name: String::from(job_name),
        launched_tick: runtime::clock(),
    });
    Some(child_pid)
}

pub(super) fn bind_app_firewall_role(rbus: &mut RBusStack, pid: u64, role: &str) {
    let req = CallRequest {
        service: String::from("net"),
        action: String::from("set_app_policy"),
        resource: String::from("service:net"),
        args: vec![
            (String::from("target"), Value::Str(format!("{pid}"))),
            (
                String::from("policy"),
                Value::Str(String::from("bind_role")),
            ),
            (String::from("role"), Value::Str(String::from(role))),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let _ = rbus.client.call(&req);
}

#[allow(clippy::too_many_arguments)]
pub(super) fn notes_node(
    id: u64,
    role: &str,
    name: &str,
    text: &str,
    value: &str,
    focused: bool,
    bounds: (u64, u64, u64, u64),
    actions: &[&str],
    children: &[u64],
) -> Value {
    Value::Map(vec![
        (String::from("id"), Value::U64(id)),
        (String::from("role"), Value::Str(String::from(role))),
        (String::from("name"), Value::Str(String::from(name))),
        (String::from("text"), Value::Str(String::from(text))),
        (String::from("value"), Value::Str(String::from(value))),
        (String::from("href"), Value::Str(String::new())),
        (String::from("focused"), Value::Bool(focused)),
        (String::from("x"), Value::U64(bounds.0)),
        (String::from("y"), Value::U64(bounds.1)),
        (String::from("w"), Value::U64(bounds.2)),
        (String::from("h"), Value::U64(bounds.3)),
        (
            String::from("actions"),
            Value::List(
                actions
                    .iter()
                    .map(|&a| Value::Str(String::from(a)))
                    .collect(),
            ),
        ),
        (
            String::from("children"),
            Value::List(children.iter().map(|&c| Value::U64(c)).collect()),
        ),
    ])
}

pub(super) fn launch_notes_window(rbus: &mut RBusStack) {
    let open_req = CallRequest {
        service: String::from("ui"),
        action: String::from("open"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("title"), Value::Str(String::from("Notes"))),
            (String::from("x"), Value::U64(28)),
            (String::from("y"), Value::U64(474)),
            (String::from("w"), Value::U64(420)),
            (String::from("h"), Value::U64(260)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let Ok(open_resp) = rbus.client.call(&open_req) else {
        return;
    };
    if open_resp.status.is_err() {
        return;
    }
    let Some(window_id) = open_resp.payload.get("window_id").and_then(Value::as_u64) else {
        return;
    };

    let nodes = vec![
        notes_node(
            0,
            "window",
            "Notes",
            "",
            "",
            false,
            (0, 0, 416, 232),
            &[],
            &[1, 2, 3, 4],
        ),
        notes_node(
            1,
            "heading",
            "NotesHeading",
            "RusticOS Notes",
            "",
            false,
            (14, 12, 388, 22),
            &[],
            &[],
        ),
        notes_node(
            2,
            "label",
            "NotesPrompt",
            "Native semantic scratchpad (click to type):",
            "",
            false,
            (14, 42, 388, 20),
            &[],
            &[],
        ),
        notes_node(
            3,
            "text_input",
            "NoteInput",
            "",
            "Hello RusticOS Desktop!",
            true,
            (14, 72, 388, 32),
            &["focus", "set_value", "submit"],
            &[],
        ),
        notes_node(
            4,
            "button",
            "SaveNote",
            "Save Note",
            "",
            false,
            (14, 118, 120, 30),
            &["focus", "click"],
            &[],
        ),
    ];
    let scene_req = CallRequest {
        service: String::from("ui"),
        action: String::from("set_scene"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("window_id"), Value::U64(window_id)),
            (String::from("nodes"), Value::List(nodes)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let _ = rbus.client.call(&scene_req);
}

pub(super) fn launch_terminal_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    args: &str,
) {
    // Interactive terminal grants match the signed-in user's authority:
    // full read/write/create/delete inside the user's writable scope, plus
    // diagnostic and network services needed for ping, ip, curl, wifi, ps, dmesg, etc.
    let (_, home, is_admin) = query_active_session(rbus);
    let edit_scope = if is_admin { String::from("/") } else { home };
    let net_mask = if is_admin {
        ActionMask::READ | ActionMask::WRITE
    } else {
        ActionMask::READ
    };
    let sys_mask = if is_admin {
        ActionMask::READ | ActionMask::WRITE
    } else {
        ActionMask::READ
    };
    let ssh_mask = if is_admin {
        ActionMask::READ | ActionMask::WRITE
    } else {
        ActionMask::READ
    };
    let grants = [
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("pty")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("session")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("net")),
            net_mask,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("sys")),
            sys_mask,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("pkg")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("apps")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("ssh")),
            ssh_mask,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(edit_scope),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
    ];
    spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/desktop-term.elf",
            args,
            grants: &grants,
            admin_rbus: false,
            expires_tick: None,
        },
    );
}

pub(super) fn launch_files_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    args: &str,
) {
    let (_, home, is_admin) = query_active_session(rbus);
    let effective_args = if !is_admin && !args.contains("path=") {
        if args.is_empty() {
            format!("path={home}")
        } else {
            format!("{args} path={home}")
        }
    } else {
        String::from(args)
    };
    let mut grants = vec![
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("sys")),
            LAUNCH_SURFACE_SYS,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("session")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
    ];
    if is_admin {
        grants.push((
            ResourceScope::Workspace(String::from("/")),
            ActionMask::READ
                | ActionMask::WRITE
                | ActionMask::CREATE
                | ActionMask::DELETE
                | ActionMask::SNAPSHOT
                | ActionMask::ROLLBACK,
            ConfirmationPolicy::None,
        ));
    } else {
        // Confine standard users strictly to their own `/home/<user>` and `/mnt/usb`.
        grants.push((
            ResourceScope::Workspace(home),
            ActionMask::READ
                | ActionMask::WRITE
                | ActionMask::CREATE
                | ActionMask::DELETE
                | ActionMask::SNAPSHOT
                | ActionMask::ROLLBACK,
            ConfirmationPolicy::None,
        ));
        grants.push((
            ResourceScope::Workspace(String::from("/mnt/usb")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ));
    }
    spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/files.elf",
            args: &effective_args,
            grants: &grants,
            admin_rbus: false,
            expires_tick: None,
        },
    );
}

pub(super) fn launch_install_gui_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
) {
    let grants = [
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ
                | ActionMask::WRITE
                | ActionMask::CREATE
                | ActionMask::DELETE
                | ActionMask::ADMIN,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("net")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("audio")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("sys")),
            ActionMask::READ | ActionMask::ADMIN,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/etc")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
    ];
    spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/install-gui.elf",
            args: "win_x=210 win_y=110 win_w=860 win_h=560",
            grants: &grants,
            admin_rbus: false,
            expires_tick: None,
        },
    );
}

pub(super) fn launch_login_gui_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    desktop_session: &mut DesktopSessionState,
    mode: &str,
) {
    if let Some(pid) = desktop_session.login_gui_pid
        && jobs.iter().any(|j| j.pid == pid)
    {
        return;
    }
    let args = format!("mode={mode} win_x=370 win_y=190 win_w=540 win_h=380");
    let grants = [
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ
                | ActionMask::WRITE
                | ActionMask::CREATE
                | ActionMask::DELETE
                | ActionMask::ADMIN,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("session")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("sys")),
            ActionMask::READ | ActionMask::ADMIN,
            ConfirmationPolicy::None,
        ),
    ];
    desktop_session.login_gui_pid = spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/login-gui.elf",
            args: &args,
            grants: &grants,
            admin_rbus: false,
            expires_tick: None,
        },
    );
}

pub(super) fn launch_settings_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    initial_tab: Option<&str>,
) {
    let (_, _, is_admin) = query_active_session(rbus);
    let session_mask = if is_admin {
        ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN
    } else {
        ActionMask::READ | ActionMask::WRITE
    };
    let net_mask = if is_admin {
        ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN
    } else {
        ActionMask::READ
    };
    let ssh_mask = if is_admin {
        ActionMask::READ | ActionMask::WRITE
    } else {
        ActionMask::READ
    };
    let apps_mask = if is_admin {
        ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN
    } else {
        ActionMask::READ
    };
    let sys_mask = if is_admin {
        ActionMask::READ | ActionMask::ADMIN
    } else {
        ActionMask::READ
    };
    let ui_base = ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE;
    let ui_mask = if is_admin {
        ui_base | ActionMask::ADMIN
    } else {
        ui_base
    };
    let grants = [
        (
            ResourceScope::Service(String::from("ui")),
            ui_mask,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("audio")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/vault")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("session")),
            session_mask,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("sys")),
            sys_mask,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("net")),
            net_mask,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("ssh")),
            ssh_mask,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("apps")),
            apps_mask,
            ConfirmationPolicy::None,
        ),
    ];
    let args_owned = match initial_tab.map(str::trim).filter(|t| !t.is_empty()) {
        Some(tab) => format!("win_x=180 win_y=44 win_w=720 win_h=580 tab={tab}"),
        None => String::from("win_x=180 win_y=44 win_w=720 win_h=580"),
    };
    let _ = spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/settings.elf",
            args: &args_owned,
            grants: &grants,
            admin_rbus: false,
            expires_tick: None,
        },
    );
}

pub(super) fn launch_sysmon_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    desktop_session: &mut DesktopSessionState,
) {
    publish_live_telemetry(rbus, jobs, desktop_session, true);
    let (_, _, is_admin) = query_active_session(rbus);
    let sys_mask = if is_admin {
        ActionMask::READ | ActionMask::ADMIN
    } else {
        ActionMask::READ
    };
    let grants = [
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("sys")),
            sys_mask,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("net")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("audio")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("session")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/vault")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
    ];
    let _ = spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/sysmon.elf",
            args: "win_x=150 win_y=54 win_w=580 win_h=462",
            grants: &grants,
            admin_rbus: false,
            expires_tick: None,
        },
    );
}

pub(super) fn launch_wasm_ui_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    module_path: &str,
) {
    let (_, active_home, _) = query_active_session(rbus);
    let user_home = if active_home.starts_with("/home/") {
        active_home
    } else {
        String::from("/home/user")
    };
    let _ = vfs.client.mkdir("/home");
    let _ = vfs.client.mkdir(&user_home);
    let Ok(mod_scope) = ResourceScope::workspace(module_path) else {
        return;
    };
    let Ok(home_scope) = ResourceScope::workspace(&user_home) else {
        return;
    };
    let grants = [
        (mod_scope, ActionMask::READ, ConfirmationPolicy::None),
        (
            home_scope,
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("audio")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
    ];
    let args = format!("module={module_path} scope={user_home} write=1 ui=1 audio=1");
    let _ = spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/wasm-run.elf",
            args: &args,
            grants: &grants,
            admin_rbus: false,
            expires_tick: None,
        },
    );
}

/// Launches an installed user-space native ELF64 GUI application (e.g. freestanding C11
/// apps installed under `/apps/`, `/opt/`, `/work/`, or `/home/`) with least-privilege
/// `service:ui` and scoped active-user home grants (never `/bin/` system daemons).
pub(super) fn launch_user_elf_ui_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    elf_path: &str,
) {
    let allowed_prefix = elf_path.starts_with("/apps/")
        || elf_path.starts_with("/opt/")
        || elf_path.starts_with("/work/")
        || elf_path.starts_with("/home/");
    if !allowed_prefix || elf_path.contains("..") || vfs.client.stat(elf_path).is_err() {
        return;
    }
    let (_, active_home, _) = query_active_session(rbus);
    let user_home = if active_home.starts_with("/home/") {
        active_home
    } else {
        String::from("/home/user")
    };
    let _ = vfs.client.mkdir("/home");
    let _ = vfs.client.mkdir(&user_home);
    let Ok(home_scope) = ResourceScope::workspace(&user_home) else {
        return;
    };
    let grants = [
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("audio")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            home_scope,
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
            ConfirmationPolicy::None,
        ),
    ];
    let _ = spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path,
            args: "",
            grants: &grants,
            admin_rbus: false,
            expires_tick: None,
        },
    );
}

pub(super) fn close_windows_for_pid(rbus: &mut RBusStack, target_pid: u64) {
    let Ok(resp) = rbus.client.call(&CallRequest {
        service: String::from("ui"),
        action: String::from("windows"),
        resource: String::from("service:ui"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }) else {
        return;
    };
    let Some(Value::List(items)) = resp.payload.get("windows") else {
        return;
    };
    for item in items {
        let owner = item.get("owner_pid").and_then(Value::as_u64).unwrap_or(0);
        let wid = item.get("id").and_then(Value::as_u64).unwrap_or(0);
        if owner == target_pid && wid > 0 {
            let _ = rbus.client.call(&CallRequest {
                service: String::from("ui"),
                action: String::from("close"),
                resource: String::from("service:ui"),
                args: vec![(String::from("window_id"), Value::U64(wid))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            });
        }
    }
}

pub(super) fn launch_store_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    extra_args: &str,
) {
    let (_, _, is_admin) = query_active_session(rbus);
    let (pkg_mask, net_mask, sys_mask) = if is_admin {
        (
            ActionMask::READ | ActionMask::ADMIN | ActionMask::ROLLBACK,
            ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN,
            LAUNCH_SURFACE_SYS | ActionMask::ADMIN,
        )
    } else {
        (ActionMask::READ, ActionMask::READ, LAUNCH_SURFACE_SYS)
    };
    let args = if extra_args.is_empty() {
        String::from("win_x=180 win_y=64 win_w=680 win_h=480")
    } else {
        format!("win_x=180 win_y=64 win_w=680 win_h=480 {extra_args}")
    };
    let grants = [
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("pkg")),
            pkg_mask,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("net")),
            net_mask,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("session")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("sys")),
            sys_mask,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/packages")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/apps")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/opt")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/etc/pkg")),
            ActionMask::READ,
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
            elf_path: "/bin/store.elf",
            args: &args,
            grants: &grants,
            admin_rbus: false,
            expires_tick: None,
        },
    ) {
        bind_app_firewall_role(rbus, pid, "store");
    }
}

pub(super) fn launch_editor_gui_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    path: Option<&str>,
) {
    if vfs.client.stat("/bin/editor-gui.elf").is_err() {
        launch_notes_window(rbus);
        return;
    }
    let (_, home, is_admin) = query_active_session(rbus);
    let args = match path {
        Some(p) if p.starts_with('/') && !p.contains("..") => {
            format!("win_x=160 win_y=72 win_w=660 win_h=460 path={p}")
        }
        _ if !is_admin => {
            format!("win_x=160 win_y=72 win_w=660 win_h=460 path={home}/notes.txt")
        }
        _ => String::from("win_x=160 win_y=72 win_w=660 win_h=460 path=/work/notes.txt"),
    };
    let mut grants = vec![
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("session")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
    ];
    if is_admin {
        grants.push((
            ResourceScope::Workspace(String::from("/")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::SNAPSHOT,
            ConfirmationPolicy::None,
        ));
    } else {
        grants.push((
            ResourceScope::Workspace(home),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::SNAPSHOT,
            ConfirmationPolicy::None,
        ));
        grants.push((
            ResourceScope::Workspace(String::from("/mnt/usb")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
            ConfirmationPolicy::None,
        ));
    }
    let _ = spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/editor-gui.elf",
            args: &args,
            grants: &grants,
            admin_rbus: false,
            expires_tick: None,
        },
    );
}

pub(super) fn is_viewer_media_path(path: &str) -> bool {
    let Some(ext) = path.rsplit('.').next() else {
        return false;
    };
    ext.eq_ignore_ascii_case("png")
        || ext.eq_ignore_ascii_case("jpg")
        || ext.eq_ignore_ascii_case("jpeg")
        || ext.eq_ignore_ascii_case("ppm")
        || ext.eq_ignore_ascii_case("svg")
        || ext.eq_ignore_ascii_case("wav")
}

pub(super) fn launch_viewer_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    path: &str,
) {
    if vfs.client.stat("/bin/viewer.elf").is_err() || !path.starts_with('/') || path.contains("..")
    {
        return;
    }
    let (_, home, is_admin) = query_active_session(rbus);
    let args = format!("win_x=190 win_y=66 win_w=600 win_h=440 path={path}");
    let mut grants = vec![
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("session")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("audio")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
    ];
    if is_admin {
        grants.push((
            ResourceScope::Workspace(String::from("/")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ));
    } else {
        grants.push((
            ResourceScope::Workspace(home),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ));
        grants.push((
            ResourceScope::Workspace(String::from("/mnt/usb")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ));
    }
    let _ = spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/viewer.elf",
            args: &args,
            grants: &grants,
            admin_rbus: false,
            expires_tick: None,
        },
    );
}

pub(super) fn launch_spotlight_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    desktop_session: &mut DesktopSessionState,
) {
    if vfs.client.stat("/bin/launcher.elf").is_err() {
        return;
    }
    if let Some(pid) = desktop_session.launcher_pid
        && jobs.iter().any(|j| j.pid == pid)
    {
        return;
    }
    let (_, home, is_admin) = query_active_session(rbus);
    let scope = if is_admin {
        String::from("/work")
    } else {
        home.clone()
    };
    let args = format!("win_x=290 win_y=90 win_w=700 win_h=480 scope={scope}");
    let mut grants = vec![
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("session")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("sys")),
            LAUNCH_SURFACE_SYS,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("apps")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
    ];
    if is_admin {
        grants.push((
            ResourceScope::Workspace(String::from("/")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ));
    } else {
        grants.push((
            ResourceScope::Workspace(home),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ));
        grants.push((
            ResourceScope::Workspace(String::from("/apps")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ));
        grants.push((
            ResourceScope::Workspace(String::from("/opt")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ));
    }
    desktop_session.launcher_pid = spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/launcher.elf",
            args: &args,
            grants: &grants,
            admin_rbus: false,
            expires_tick: None,
        },
    );
}

pub(super) fn launch_hwdiag_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
) {
    if vfs.client.stat("/bin/hwdiag.elf").is_err() {
        return;
    }
    let grants = [
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("audio")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("net")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("sys")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/vault")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/mnt/usb")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/tmp")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
            ConfirmationPolicy::None,
        ),
    ];
    let _ = spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/hwdiag.elf",
            args: "win_x=110 win_y=56 win_w=600 win_h=460",
            grants: &grants,
            admin_rbus: false,
            expires_tick: None,
        },
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn dispatch_desktop_app_launch(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    desktop_session: &mut DesktopSessionState,
    app: &str,
) {
    match app.trim() {
        "notes" | "editor" => launch_editor_gui_app(me, vfs, rbus, jobs, pending_rbus, None),
        "store" => launch_store_app(me, vfs, rbus, jobs, pending_rbus, ""),
        "terminal" | "new_terminal" => launch_terminal_app(
            me,
            vfs,
            rbus,
            jobs,
            pending_rbus,
            "win_x=48 win_y=44 win_w=620 win_h=420",
        ),
        "files" => launch_files_app(
            me,
            vfs,
            rbus,
            jobs,
            pending_rbus,
            "win_x=120 win_y=64 win_w=620 win_h=440",
        ),
        "guard" | "approvals" | "agents" | "shield" => {
            let (_, _, is_admin) = query_active_session(rbus);
            if !is_admin {
                notify_desktop_toast(rbus, "Admin Required", "Agents requires admin role");
            } else {
                let _ = spawn_launcher_elf(
                    me,
                    vfs,
                    rbus,
                    jobs,
                    pending_rbus,
                    LauncherSpec {
                        elf_path: "/bin/approvals.elf",
                        args: "win_x=96 win_y=48 win_w=860 win_h=540",
                        grants: &[],
                        admin_rbus: true,
                        expires_tick: None,
                    },
                );
            }
        }
        #[cfg(feature = "assistant")]
        "ai" | "copilot" => {
            super::assistant_launch::launch_assistant_app(me, vfs, rbus, jobs, pending_rbus)
        }
        #[cfg(not(feature = "assistant"))]
        "ai" | "copilot" => {
            notify_desktop_toast(
                rbus,
                "AI Assistant Disabled",
                "Disabled in this Clean Edition build",
            );
        }
        "browser" | "firefox" => {
            app_domain::launch_default_browser_app(me, vfs, rbus, jobs, pending_rbus, false, None)
        }
        "browser-fallback" => {
            app_domain::launch_default_browser_app(me, vfs, rbus, jobs, pending_rbus, true, None)
        }
        "settings" => launch_settings_app(me, vfs, rbus, jobs, pending_rbus, None),
        s if s.starts_with("settings:") => launch_settings_app(
            me,
            vfs,
            rbus,
            jobs,
            pending_rbus,
            s.strip_prefix("settings:"),
        ),
        "sysmon" => launch_sysmon_app(me, vfs, rbus, jobs, pending_rbus, desktop_session),
        "hwdiag" => launch_hwdiag_app(me, vfs, rbus, jobs, pending_rbus),
        "inspector" => {
            let (_, _, is_admin) = query_active_session(rbus);
            if !is_admin {
                notify_desktop_toast(rbus, "Admin Required", "RBus Inspector requires admin role");
            } else if vfs.client.stat("/bin/rbus-inspector.elf").is_ok() {
                let _ = spawn_launcher_elf(
                    me,
                    vfs,
                    rbus,
                    jobs,
                    pending_rbus,
                    LauncherSpec {
                        elf_path: "/bin/rbus-inspector.elf",
                        args: "win_x=100 win_y=48 win_w=760 win_h=480",
                        grants: &[],
                        admin_rbus: true,
                        expires_tick: None,
                    },
                );
            }
        }
        "launcher" | "apps" | "spotlight" => {
            launch_spotlight_app(me, vfs, rbus, jobs, pending_rbus, desktop_session)
        }
        _ => {}
    }
}
