// SPDX-License-Identifier: Apache-2.0
//! Ring-3 VT-x / VT-d Driver Domain VM lifecycle manager (`M72`/`M95`).

use alloc::{format, string::String, vec};
use rustic_sdk::{
    Error,
    abi::{ipc, runtime as abi},
    ipc::{Endpoint, Message},
    rbus::{
        ActionMask, AutonomyMode, CallRequest, ConfirmationPolicy, DEFAULT_BOOT_GEN,
        GrantIssuePayload, ResourceScope, SubjectId, Value,
    },
    runtime,
    vfs::VfsRights,
};

use super::drivers::{attach_audio_endpoint_to_rbus, probe_blk_geometry, probe_driver_info_words};
use super::{
    BLK_OP_EXIT, INPUT_OP_EXIT, InputDriverProbe, NET_OP_EXIT, PROBE_TIMEOUT_TICKS, RBusStack,
    SHUTDOWN_GRACE_TICKS, SND_OP_EXIT, VfsStack, connect_unprivileged_rbus, kill_and_reap,
    reap_with_grace, send_driver_exit, try_reap,
};

/// Control-channel opcodes and auxiliary passthrough flags shared with
/// `apps/driver-vm-srv/src/protocol.rs`.
const DRV_VM_OP_READY: u64 = 1;
const DRV_VM_OP_EXIT: u64 = 2;
const DRV_VM_OP_ATTACH_AUX: u64 = 3;
const AUX_FLAG_CLAIM_AUDIO: u64 = 1 << 0;
const AUX_FLAG_CLAIM_I2C_INPUT: u64 = 1 << 1;

/// Live handle to a persistent external-Linux Driver Domain VM managed by `supervisor`.
pub(crate) struct DriverVmHandle {
    pub(super) pid: u64,
    ctrl_ep: Endpoint,
    pub(super) net_ep: Option<u64>,
    pub(super) blk_ep: Option<u64>,
    pub(super) snd_ep: Option<u64>,
    pub(super) input_ep: Option<u64>,
    subject: SubjectId,
}

/// Returns `true` strictly when native `i2c-hid-drv` exited with bring-up failure `E3..=E10`.
pub(super) const fn should_claim_i2c_input(touchpad_exit: Option<u64>) -> bool {
    matches!(touchpad_exit, Some(3..=10))
}

fn close_ep_token(token: u64) {
    if token != 0 {
        let _ = Endpoint::from_bootstrap(token).close();
    }
}

fn close_ep_tokens(tokens: &[u64]) {
    for &token in tokens {
        close_ep_token(token);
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
/// - auxiliary `(snd_ep, input_ep, aux_flags)` registered over `ctrl_ep` via
///   [`DRV_VM_OP_ATTACH_AUX`]
///
/// Behavior:
/// - If an external Linux `bzImage` boots persistently, `driver-vm-srv` publishes telemetry
///   and sends [`DRV_VM_OP_READY`]; `sup_rpc_ep` is moved to `rbus-broker` via
///   `broker.attach_driver_vm`, and this function returns `Some(DriverVmHandle)` holding
///   `net_ep` for optional `net-srv` L2 attachment, `blk_ep` for VMD/RAID storage probing,
///   `snd_ep` for optional Audio-Domain fallback, and `input_ep` for gated I2C HID touchpad
///   fallback until [`stop_driver_vm`] runs at shutdown.
/// - If the embedded microguest or standby path runs (e.g. CI VMs), `driver-vm-srv`
///   publishes telemetry, tears down all VM/VMO frames, closes its endpoints, and exits
///   immediately; this function closes all supervisor-side endpoints, reaps it, revokes the
///   RBus grant, and returns `None`.
pub(super) fn start_driver_vm(
    me: u64,
    vfs: Option<&mut VfsStack>,
    rbus: &mut RBusStack,
    claim_audio: bool,
    claim_i2c_input: bool,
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
        close_ep_tokens(&[sup_rpc_ep, sup_net_ep, sup_ctrl_token]);
        let _ = rbus.client.revoke_subject(subject);
        kill_and_reap(child_pid);
        return None;
    };
    let (sup_blk_ep, drv_blk_ep) = (blk_pair[0], blk_pair[1]);

    let Ok(snd_pair) = runtime::control([abi::CONNECT, me, child_pid, 0, 0, 0, 0, 0]) else {
        close_ep_tokens(&[sup_blk_ep, sup_rpc_ep, sup_net_ep, sup_ctrl_token]);
        let _ = rbus.client.revoke_subject(subject);
        kill_and_reap(child_pid);
        return None;
    };
    let (sup_snd_ep, drv_snd_ep) = (snd_pair[0], snd_pair[1]);

    let Ok(input_pair) = runtime::control([abi::CONNECT, me, child_pid, 0, 0, 0, 0, 0]) else {
        close_ep_tokens(&[
            sup_snd_ep,
            sup_blk_ep,
            sup_rpc_ep,
            sup_net_ep,
            sup_ctrl_token,
        ]);
        let _ = rbus.client.revoke_subject(subject);
        kill_and_reap(child_pid);
        return None;
    };
    let (sup_input_ep, drv_input_ep) = (input_pair[0], input_pair[1]);

    let ctrl_ep = Endpoint::from_bootstrap(sup_ctrl_token);
    let max_u16 = u64::from(u16::MAX);
    if child_ctrl_ep > max_u16
        || drv_net_ep > max_u16
        || drv_rpc_ep > max_u16
        || drv_blk_ep > max_u16
    {
        close_ep_tokens(&[sup_input_ep, sup_snd_ep, sup_blk_ep, sup_rpc_ep, sup_net_ep]);
        let _ = ctrl_ep.close();
        let _ = rbus.client.revoke_subject(subject);
        kill_and_reap(child_pid);
        return None;
    }

    let packed_ctrl = (child_ctrl_ep & 0xFFFF)
        | ((drv_net_ep & 0xFFFF) << 16)
        | ((drv_rpc_ep & 0xFFFF) << 32)
        | ((drv_blk_ep & 0xFFFF) << 48);

    // Enqueue `DRV_VM_OP_ATTACH_AUX` on `ctrl_ep` right before `START` so `driver-vm-srv`
    // deterministically reads `aux_flags` and `(drv_snd_ep, drv_input_ep)` on its first
    // non-blocking poll before `probe_hardware()` without any SMP startup race.
    let mut aux_flags = 0u64;
    if claim_audio {
        aux_flags |= AUX_FLAG_CLAIM_AUDIO;
    }
    if claim_i2c_input {
        aux_flags |= AUX_FLAG_CLAIM_I2C_INPUT;
    }
    let aux_req = abi::encode([
        DRV_VM_OP_ATTACH_AUX,
        drv_snd_ep,
        drv_input_ep,
        aux_flags,
        0,
        0,
        0,
        0,
    ]);
    let aux_queued = Message::new(3, &aux_req)
        .ok()
        .is_some_and(|msg| ctrl_ep.send(&msg).is_ok());
    if !aux_queued
        || runtime::control([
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
        close_ep_tokens(&[sup_input_ep, sup_snd_ep, sup_blk_ep, sup_rpc_ep, sup_net_ep]);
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
                        snd_ep: Some(sup_snd_ep),
                        input_ep: Some(sup_input_ep),
                        subject,
                    });
                }
            }
            Err(Error::Ipc(ipc::Error::WouldBlock)) => {
                if try_reap(child_pid) {
                    close_ep_tokens(&[
                        sup_input_ep,
                        sup_snd_ep,
                        sup_blk_ep,
                        sup_rpc_ep,
                        sup_net_ep,
                    ]);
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

    close_ep_tokens(&[sup_input_ep, sup_snd_ep, sup_blk_ep, sup_rpc_ep, sup_net_ep]);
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

/// Probes `INPUT_OP_INFO` on the live `driver-vm-srv` input endpoint and returns an
/// [`InputDriverProbe`] when at least one guest input device (`words[1] > 0`) is exposed.
///
/// Detaches and closes the unused `input_ep` with [`INPUT_OP_EXIT`] (without stopping the VM)
/// when no guest input devices are present.
pub(super) fn take_driver_vm_input(
    driver_vm: &mut Option<DriverVmHandle>,
) -> Option<InputDriverProbe> {
    let vm = driver_vm.as_mut()?;
    let sup_input_ep = vm.input_ep.take()?;
    let probe = Endpoint::from_bootstrap(sup_input_ep);
    if let Some(words) = probe_driver_info_words(&probe, vm.pid)
        && words[1] > 0
    {
        Some(InputDriverProbe {
            pid: vm.pid,
            driver_id: abi::DRIVER_VM_SRV,
            sup_ep: sup_input_ep,
            usb_block_ep: None,
            usb_net_ep: None,
            usb_audio_ep: None,
        })
    } else {
        send_driver_exit(&probe, INPUT_OP_EXIT);
        let _ = probe.close();
        None
    }
}

/// Detaches and closes an unused `driver-vm-srv` input endpoint when native input is active.
pub(super) fn close_unused_driver_vm_input(driver_vm: &mut Option<DriverVmHandle>) {
    if let Some(vm) = driver_vm.as_mut()
        && let Some(iep) = vm.input_ep.take()
    {
        let ep = Endpoint::from_bootstrap(iep);
        send_driver_exit(&ep, INPUT_OP_EXIT);
        let _ = ep.close();
    }
}

/// Probes `SND_OP_INFO` on the live `driver-vm-srv` audio endpoint and attaches it to
/// `rbus-broker` via `broker.attach_audio` when at least one output stream (`words[1] > 0`)
/// is exposed and no native/USB audio backend was attached.
pub(super) fn take_driver_vm_audio(
    me: u64,
    rbus: &mut RBusStack,
    driver_vm: &mut Option<DriverVmHandle>,
) -> Option<(u64, u64)> {
    let vm = driver_vm.as_mut()?;
    let sup_snd_ep = vm.snd_ep.take()?;
    let probe = Endpoint::from_bootstrap(sup_snd_ep);
    if let Some(words) = probe_driver_info_words(&probe, vm.pid)
        && words[1] > 0
    {
        if attach_audio_endpoint_to_rbus(me, rbus, sup_snd_ep, vm.pid, true) {
            return Some((vm.pid, abi::DRIVER_VM_SRV));
        }
        return None;
    }
    send_driver_exit(&probe, SND_OP_EXIT);
    let _ = probe.close();
    None
}

/// Detaches and closes an unused `driver-vm-srv` audio endpoint when native or USB audio
/// was selected instead.
pub(super) fn close_unused_driver_vm_audio(driver_vm: &mut Option<DriverVmHandle>) {
    if let Some(vm) = driver_vm.as_mut()
        && let Some(sep) = vm.snd_ep.take()
    {
        let ep = Endpoint::from_bootstrap(sep);
        send_driver_exit(&ep, SND_OP_EXIT);
        let _ = ep.close();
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
    if let Some(sep) = handle.snd_ep.take() {
        let ep = Endpoint::from_bootstrap(sep);
        send_driver_exit(&ep, SND_OP_EXIT);
        let _ = ep.close();
    }
    if let Some(iep) = handle.input_ep.take() {
        let ep = Endpoint::from_bootstrap(iep);
        send_driver_exit(&ep, INPUT_OP_EXIT);
        let _ = ep.close();
    }
    send_driver_exit(&handle.ctrl_ep, DRV_VM_OP_EXIT);
    let _ = handle.ctrl_ep.close();
    reap_with_grace(handle.pid, SHUTDOWN_GRACE_TICKS);
    if let Some(rbus_stack) = rbus {
        let _ = rbus_stack.client.revoke_subject(handle.subject);
    }
}
