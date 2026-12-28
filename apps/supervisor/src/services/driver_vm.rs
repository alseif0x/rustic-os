// SPDX-License-Identifier: Apache-2.0
//! Ring-3 VT-x / VT-d Driver Domain VM lifecycle manager (`M72`/`M95`).

use alloc::{format, string::String, vec};
use rustic_sdk::{
    Error,
    abi::{ipc, runtime as abi},
    ipc::Endpoint,
    rbus::{
        ActionMask, AutonomyMode, CallRequest, ConfirmationPolicy, DEFAULT_BOOT_GEN,
        GrantIssuePayload, ResourceScope, SubjectId, Value,
    },
    runtime,
    vfs::VfsRights,
};

use super::drivers::{probe_blk_geometry, probe_driver_info_words};
use super::{
    BLK_OP_EXIT, NET_OP_EXIT, PROBE_TIMEOUT_TICKS, RBusStack, SHUTDOWN_GRACE_TICKS, VfsStack,
    connect_unprivileged_rbus, kill_and_reap, reap_with_grace, send_driver_exit, try_reap,
};

/// Control-channel opcodes shared with `apps/driver-vm-srv/src/protocol.rs`.
const DRV_VM_OP_READY: u64 = 1;
const DRV_VM_OP_EXIT: u64 = 2;

/// Live handle to a persistent external-Linux Driver Domain VM managed by `supervisor`.
pub(crate) struct DriverVmHandle {
    pub(super) pid: u64,
    ctrl_ep: Endpoint,
    pub(super) net_ep: Option<u64>,
    pub(super) blk_ep: Option<u64>,
    subject: SubjectId,
}

fn close_ep_token(token: u64) {
    if token != 0 {
        let _ = Endpoint::from_bootstrap(token).close();
    }
}

fn attach_rpc_to_rbus(me: u64, rbus: &mut RBusStack, sup_rpc_ep: u64, child_pid: u64) {
    let Ok(moved) = runtime::control([
        abi::MOVE_ENDPOINT,
        me,
        sup_rpc_ep,
        rbus.rbus_pid,
        u64::from(ipc::READ | ipc::WRITE),
        0,
        0,
        0,
    ]) else {
        close_ep_token(sup_rpc_ep);
        return;
    };
    let rbus_rpc_ep = moved[0];
    let attach_req = CallRequest {
        service: String::from("broker"),
        action: String::from("attach_driver_vm"),
        resource: String::from("service:net"),
        args: vec![
            (String::from("endpoint"), Value::U64(rbus_rpc_ep)),
            (String::from("pid"), Value::U64(child_pid)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let attached = rbus
        .client
        .call(&attach_req)
        .is_ok_and(|resp| resp.status.is_ok());
    if !attached {
        let _ = runtime::control([
            abi::CLOSE_ENDPOINT,
            rbus.rbus_pid,
            rbus_rpc_ep,
            0,
            0,
            0,
            0,
            0,
        ]);
    }
}

/// Spawns builtin `driver-vm-srv` (`DRIVER_VM_SRV = 23`) with least-privilege capabilities:
/// - `service:net` (`READ | WRITE | ADMIN`) RBus grant
/// - optional read-only VFS endpoint strictly confined to `/var/pkg`
/// - packed `(ctrl_ep, net_ep, rpc_ep, blk_ep)` passed as `START` arg 2
///
/// Behavior:
/// - If an external Linux `bzImage` boots persistently, `driver-vm-srv` publishes telemetry
///   and sends [`DRV_VM_OP_READY`]; `sup_rpc_ep` is moved to `rbus-broker` via
///   `broker.attach_driver_vm`, and this function returns `Some(DriverVmHandle)` holding
///   `net_ep` for optional `net-srv` L2 attachment and `blk_ep` for VMD/RAID storage
///   probing and installation until [`stop_driver_vm`] runs at shutdown.
/// - If the embedded microguest or standby path runs (e.g. CI VMs), `driver-vm-srv`
///   publishes telemetry, tears down all VM/VMO frames, closes its endpoints, and exits
///   immediately; this function closes all supervisor-side endpoints, reaps it, revokes the
///   RBus grant, and returns `None`.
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

    let Ok(net_pair) = runtime::control([abi::CONNECT, me, child_pid, 0, 0, 0, 0, 0]) else {
        close_ep_token(sup_ctrl_token);
        let _ = rbus.client.revoke_subject(subject);
        kill_and_reap(child_pid);
        return None;
    };
    let (sup_net_ep, drv_net_ep) = (net_pair[0], net_pair[1]);

    let Ok(rpc_pair) = runtime::control([abi::CONNECT, me, child_pid, 0, 0, 0, 0, 0]) else {
        close_ep_token(sup_net_ep);
        close_ep_token(sup_ctrl_token);
        let _ = rbus.client.revoke_subject(subject);
        kill_and_reap(child_pid);
        return None;
    };
    let (sup_rpc_ep, drv_rpc_ep) = (rpc_pair[0], rpc_pair[1]);

    let Ok(blk_pair) = runtime::control([abi::CONNECT, me, child_pid, 0, 0, 0, 0, 0]) else {
        close_ep_token(sup_rpc_ep);
        close_ep_token(sup_net_ep);
        close_ep_token(sup_ctrl_token);
        let _ = rbus.client.revoke_subject(subject);
        kill_and_reap(child_pid);
        return None;
    };
    let (sup_blk_ep, drv_blk_ep) = (blk_pair[0], blk_pair[1]);

    let ctrl_ep = Endpoint::from_bootstrap(sup_ctrl_token);
    let max_u16 = u64::from(u16::MAX);
    if child_ctrl_ep > max_u16
        || drv_net_ep > max_u16
        || drv_rpc_ep > max_u16
        || drv_blk_ep > max_u16
    {
        close_ep_token(sup_blk_ep);
        close_ep_token(sup_rpc_ep);
        close_ep_token(sup_net_ep);
        let _ = ctrl_ep.close();
        let _ = rbus.client.revoke_subject(subject);
        kill_and_reap(child_pid);
        return None;
    }

    let packed_ctrl = (child_ctrl_ep & 0xFFFF)
        | ((drv_net_ep & 0xFFFF) << 16)
        | ((drv_rpc_ep & 0xFFFF) << 32)
        | ((drv_blk_ep & 0xFFFF) << 48);

    if runtime::control([
        abi::START,
        child_pid,
        child_rbus_ep,
        child_vfs_ep,
        packed_ctrl,
        0,
        0,
        0,
    ])
    .is_err()
    {
        close_ep_token(sup_blk_ep);
        close_ep_token(sup_rpc_ep);
        close_ep_token(sup_net_ep);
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
                    attach_rpc_to_rbus(me, rbus, sup_rpc_ep, child_pid);
                    return Some(DriverVmHandle {
                        pid: child_pid,
                        ctrl_ep,
                        net_ep: Some(sup_net_ep),
                        blk_ep: Some(sup_blk_ep),
                        subject,
                    });
                }
            }
            Err(Error::Ipc(ipc::Error::WouldBlock)) => {
                if try_reap(child_pid) {
                    close_ep_token(sup_blk_ep);
                    close_ep_token(sup_rpc_ep);
                    close_ep_token(sup_net_ep);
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

    close_ep_token(sup_blk_ep);
    close_ep_token(sup_rpc_ep);
    close_ep_token(sup_net_ep);
    let _ = ctrl_ep.close();
    reap_with_grace(child_pid, SHUTDOWN_GRACE_TICKS);
    let _ = rbus.client.revoke_subject(subject);
    None
}

/// Probes `NET_OP_INFO` on the live `driver-vm-srv` L2 Ethernet endpoint and takes ownership
/// of it for `net-srv` when no native PCIe or USB-Ethernet NIC is available.
pub(super) fn take_driver_vm_net(
    driver_vm: &mut Option<DriverVmHandle>,
) -> Option<(u64, u64, u64, &'static str)> {
    let vm = driver_vm.as_mut()?;
    let sup_net_ep = vm.net_ep.take()?;
    let probe = Endpoint::from_bootstrap(sup_net_ep);
    if let Some(words) = probe_driver_info_words(&probe, vm.pid) {
        let label = match words[3] {
            10 => "driver-vm-wifi",
            11 => "driver-vm-eth",
            _ => "driver-vm-virt",
        };
        Some((vm.pid, sup_net_ep, abi::DRIVER_VM_SRV, label))
    } else {
        send_driver_exit(&probe, NET_OP_EXIT);
        let _ = probe.close();
        None
    }
}

/// Detaches and closes an unused `driver-vm-srv` L2 Ethernet endpoint when a native or USB NIC
/// was selected instead.
pub(super) fn close_unused_driver_vm_net(driver_vm: &mut Option<DriverVmHandle>) {
    if let Some(vm) = driver_vm.as_mut()
        && let Some(nep) = vm.net_ep.take()
    {
        let ep = Endpoint::from_bootstrap(nep);
        send_driver_exit(&ep, NET_OP_EXIT);
        let _ = ep.close();
    }
}

/// Appends one probed target disk and its GPT summary to the hardware-inventory CSV strings.
pub(super) fn append_probed_disk_csv(
    disks_csv: &mut String,
    disk_gpt_csv: &mut String,
    drv: &str,
    sectors: u64,
    gpt: &super::disk_probe::DiskGptProbe,
) {
    let mib = (sectors.saturating_mul(512)) / (1024 * 1024);
    if !disks_csv.is_empty() {
        disks_csv.push(',');
    }
    disks_csv.push_str(&format!("{drv}:{sectors}:{mib}"));
    if !disk_gpt_csv.is_empty() {
        disk_gpt_csv.push(',');
    }
    disk_gpt_csv.push_str(&format!(
        "{drv}:{}:{}:{}:{}:{}",
        u8::from(gpt.has_gpt),
        u8::from(gpt.has_esp),
        gpt.part_count,
        gpt.free_mib,
        gpt.os_label
    ));
}

/// Probes geometry and UEFI GPT layout of a live `driver-vm-srv` VMD/RAID block disk without
/// closing `blk_ep` or sending [`BLK_OP_EXIT`], leaving the endpoint reusable for installation.
pub(super) fn probe_driver_vm_disk(
    driver_vm: Option<&DriverVmHandle>,
) -> Option<(u64, super::disk_probe::DiskGptProbe)> {
    let vm = driver_vm?;
    let sup_blk_ep = vm.blk_ep?;
    let ep = Endpoint::from_bootstrap(sup_blk_ep);
    let sectors = probe_blk_geometry(&ep, vm.pid)?;
    let gpt = super::disk_probe::probe_disk_gpt(&ep, vm.pid, sectors);
    Some((sectors, gpt))
}

/// Takes ownership of the live `driver-vm-srv` `BLK_OP_*` endpoint for `/bin/installer.elf`.
///
/// Restores `vm.blk_ep` when `BLK_OP_GEOMETRY` reports no ready disk (`sectors == 0`).
pub(super) fn take_driver_vm_blk(
    driver_vm: Option<&mut DriverVmHandle>,
) -> Option<(u64, u64, u64)> {
    let vm = driver_vm?;
    let sup_blk_ep = vm.blk_ep.take()?;
    let ep = Endpoint::from_bootstrap(sup_blk_ep);
    if let Some(sectors) = probe_blk_geometry(&ep, vm.pid) {
        Some((vm.pid, sup_blk_ep, sectors))
    } else {
        vm.blk_ep = Some(sup_blk_ep);
        None
    }
}

/// Gracefully signals [`DRV_VM_OP_EXIT`] to a live persistent Driver Domain VM,
/// reaps the process cleanly so all VM/VMO frames are reclaimed, and revokes its RBus grant.
pub(super) fn stop_driver_vm(mut handle: Option<DriverVmHandle>, rbus: Option<&mut RBusStack>) {
    let Some(mut handle) = handle.take() else {
        return;
    };
    if let Some(nep) = handle.net_ep.take() {
        let ep = Endpoint::from_bootstrap(nep);
        send_driver_exit(&ep, NET_OP_EXIT);
        let _ = ep.close();
    }
    if let Some(bep) = handle.blk_ep.take() {
        let ep = Endpoint::from_bootstrap(bep);
        send_driver_exit(&ep, BLK_OP_EXIT);
        let _ = ep.close();
    }
    send_driver_exit(&handle.ctrl_ep, DRV_VM_OP_EXIT);
    let _ = handle.ctrl_ep.close();
    reap_with_grace(handle.pid, SHUTDOWN_GRACE_TICKS);
    if let Some(rbus_stack) = rbus {
        let _ = rbus_stack.client.revoke_subject(handle.subject);
    }
}
