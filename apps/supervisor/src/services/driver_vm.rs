// SPDX-License-Identifier: Apache-2.0
//! Boot-time Ring-3 VT-x / VT-d Driver Domain VM probe launcher (`M72`).

use alloc::string::String;
use rustic_sdk::{
    abi::runtime as abi,
    rbus::{
        ActionMask, AutonomyMode, ConfirmationPolicy, DEFAULT_BOOT_GEN, GrantIssuePayload,
        ResourceScope, SubjectId,
    },
    runtime,
    vfs::VfsRights,
};

use super::{
    RBusStack, SHUTDOWN_GRACE_TICKS, VfsStack, connect_unprivileged_rbus, kill_and_reap,
    reap_with_grace,
};

/// Spawns builtin `driver-vm-srv` (`DRIVER_VM_SRV = 23`) once during boot with
/// least-privilege capabilities:
/// - `service:net` (`READ | WRITE | ADMIN`) RBus grant (revoked immediately on reap)
/// - optional read-only VFS endpoint strictly confined to `/var/pkg`
///
/// The service probes Intel VT-x/EPT/VT-d hardware and PCIe wireless adapters,
/// boots the isolated Driver Domain micro-VM when VT-x+EPT is available, publishes
/// telemetry + scanned 802.11 APs to `rbus-broker`, tears down all VM/VMO frames,
/// and exits cleanly so zero processes or pages leak.
pub(super) fn run_driver_vm_probe(vfs: Option<&mut VfsStack>, rbus: &mut RBusStack) {
    let Ok(spawned) = runtime::control([abi::SPAWN, abi::DRIVER_VM_SRV, 0, 0, 0, 0, 0, 0]) else {
        return;
    };
    let child_pid = spawned[0];

    let Ok(child_rbus_ep) = connect_unprivileged_rbus(rbus, child_pid) else {
        kill_and_reap(child_pid);
        return;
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
        return;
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

    if runtime::control([
        abi::START,
        child_pid,
        child_rbus_ep,
        child_vfs_ep,
        0,
        0,
        0,
        0,
    ])
    .is_err()
    {
        let _ = rbus.client.revoke_subject(subject);
        kill_and_reap(child_pid);
        return;
    }

    reap_with_grace(child_pid, SHUTDOWN_GRACE_TICKS);
    let _ = rbus.client.revoke_subject(subject);
}
