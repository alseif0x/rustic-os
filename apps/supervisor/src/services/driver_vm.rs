// SPDX-License-Identifier: Apache-2.0
//! Ring-3 VT-x / VT-d Driver Domain VM lifecycle manager (`M72`/`M95`).

use alloc::string::String;
use rustic_sdk::{
    Error,
    abi::{ipc, runtime as abi},
    ipc::Endpoint,
    rbus::{
        ActionMask, AutonomyMode, ConfirmationPolicy, DEFAULT_BOOT_GEN, GrantIssuePayload,
        ResourceScope, SubjectId,
    },
    runtime,
    vfs::VfsRights,
};

use super::{
    PROBE_TIMEOUT_TICKS, RBusStack, SHUTDOWN_GRACE_TICKS, VfsStack, connect_unprivileged_rbus,
    kill_and_reap, reap_with_grace, send_driver_exit, try_reap,
};

/// Control-channel opcodes shared with `apps/driver-vm-srv/src/protocol.rs`.
const DRV_VM_OP_READY: u64 = 1;
const DRV_VM_OP_EXIT: u64 = 2;

/// Live handle to a persistent external-Linux Driver Domain VM managed by `supervisor`.
pub(crate) struct DriverVmHandle {
    pub(super) pid: u64,
    ctrl_ep: Endpoint,
    subject: SubjectId,
}

/// Spawns builtin `driver-vm-srv` (`DRIVER_VM_SRV = 23`) with least-privilege capabilities:
/// - `service:net` (`READ | WRITE | ADMIN`) RBus grant
/// - optional read-only VFS endpoint strictly confined to `/var/pkg`
/// - supervisor lifecycle control channel passed as `START` arg 2
///
/// Behavior:
/// - If an external Linux `bzImage` boots persistently, `driver-vm-srv` publishes telemetry
///   and sends [`DRV_VM_OP_READY`]; this function returns `Some(DriverVmHandle)` so the VM
///   remains live until [`stop_driver_vm`] runs during shutdown.
/// - If the embedded microguest or standby path runs (e.g. CI VMs), `driver-vm-srv`
///   publishes telemetry, tears down all VM/VMO frames, closes the control channel, and
///   exits immediately; this function reaps it, revokes the RBus grant, and returns `None`.
pub(super) fn start_driver_vm(
    me: u64,
    vfs: Option<&mut VfsStack>,
    rbus: &mut RBusStack,
) -> Option<DriverVmHandle> {
    let spawned = runtime::control([abi::SPAWN, abi::DRIVER_VM_SRV, 0, 0, 0, 0, 0, 0]).ok()?;
    let child_pid = spawned[0];

    let Ok(child_rbus_ep) = connect_unprivileged_rbus(rbus, child_pid) else {
        kill_and_reap(child_pid);
        return None;
    };

    let subject = SubjectId::new(DEFAULT_BOOT_GEN, child_pid);
    let grant = GrantIssuePayload {
        subject,
        scope: ResourceScope::Service(String::from("net")),
        actions: ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN,
        autonomy: AutonomyMode::Delegated,
        confirmation: ConfirmationPolicy::None,
        expires_tick: None,
        snapshot_name: None,
    };
    if rbus.client.grant_issue(&grant).is_err() {
        let _ = rbus.client.revoke_subject(subject);
        kill_and_reap(child_pid);
        return None;
    }

    let child_vfs_ep = if let Some(vfs_stack) = vfs {
        match runtime::control([abi::CONNECT, vfs_stack.vfs_pid, child_pid, 0, 0, 0, 0, 0]) {
            Ok(pair) => {
                let (vfs_ep, peer_ep) = (pair[0], pair[1]);
                if vfs_stack
                    .client
                    .add_client(vfs_ep, child_pid, VfsRights::READ, "/var/pkg")
                    .is_ok()
                {
                    peer_ep
                } else {
                    let _ = runtime::control([
                        abi::CLOSE_ENDPOINT,
                        vfs_stack.vfs_pid,
                        vfs_ep,
                        0,
                        0,
                        0,
                        0,
                        0,
                    ]);
                    let _ =
                        runtime::control([abi::CLOSE_ENDPOINT, child_pid, peer_ep, 0, 0, 0, 0, 0]);
                    0
                }
            }
            Err(_) => 0,
        }
    } else {
        0
    };

    let Ok(ctrl_pair) = runtime::control([abi::CONNECT, me, child_pid, 0, 0, 0, 0, 0]) else {
        let _ = rbus.client.revoke_subject(subject);
        kill_and_reap(child_pid);
        return None;
    };
    let (sup_ctrl_token, child_ctrl_ep) = (ctrl_pair[0], ctrl_pair[1]);
    let ctrl_ep = Endpoint::from_bootstrap(sup_ctrl_token);

    if runtime::control([
        abi::START,
        child_pid,
        child_rbus_ep,
        child_vfs_ep,
        child_ctrl_ep,
        0,
        0,
        0,
    ])
    .is_err()
    {
        let _ = ctrl_ep.close();
        let _ = rbus.client.revoke_subject(subject);
        kill_and_reap(child_pid);
        return None;
    }

    let deadline = runtime::clock().saturating_add(PROBE_TIMEOUT_TICKS);
    loop {
        match ctrl_ep.receive() {
            Ok(msg) => {
                if msg.sender() == child_pid
                    && let Ok(words) = abi::decode(msg.payload())
                    && words[0] == DRV_VM_OP_READY
                {
                    return Some(DriverVmHandle {
                        pid: child_pid,
                        ctrl_ep,
                        subject,
                    });
                }
            }
            Err(Error::Ipc(ipc::Error::WouldBlock)) => {
                if try_reap(child_pid) {
                    let _ = ctrl_ep.close();
                    let _ = rbus.client.revoke_subject(subject);
                    return None;
                }
                if runtime::clock() >= deadline {
                    break;
                }
                if matches!(
                    runtime::wait_set(&[ctrl_ep.token()], 10),
                    Err(abi::Error::Closed)
                ) {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    let _ = ctrl_ep.close();
    reap_with_grace(child_pid, SHUTDOWN_GRACE_TICKS);
    let _ = rbus.client.revoke_subject(subject);
    None
}

/// Gracefully signals [`DRV_VM_OP_EXIT`] to a live persistent Driver Domain VM,
/// reaps the process cleanly so all VM/VMO frames are reclaimed, and revokes its RBus grant.
pub(super) fn stop_driver_vm(handle: Option<DriverVmHandle>, rbus: Option<&mut RBusStack>) {
    let Some(handle) = handle else {
        return;
    };
    send_driver_exit(&handle.ctrl_ep, DRV_VM_OP_EXIT);
    let _ = handle.ctrl_ep.close();
    reap_with_grace(handle.pid, SHUTDOWN_GRACE_TICKS);
    if let Some(rbus_stack) = rbus {
        let _ = rbus_stack.client.revoke_subject(handle.subject);
    }
}
