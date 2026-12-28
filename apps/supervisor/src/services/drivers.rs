// SPDX-License-Identifier: Apache-2.0
//! Ring-3 driver probing, VFS/RBus/MCP/Net/Input/GPU/Audio bring-up, and USB hotplug.

use alloc::{format, string::String, vec, vec::Vec};

use rustic_sdk::{
    abi::{block as block_abi, ipc, runtime as abi},
    ipc::{Endpoint, Message},
    rbus::{CallRequest, RBusClient, Value},
    runtime,
    vfs::{VfsClient, VfsRights},
};

use super::desktop::notify_desktop_toast;
use super::launchers::bind_app_firewall_role;
use super::telemetry::driver_short_name;
use super::*;

pub(super) fn probe_blk_geometry(endpoint: &Endpoint, driver_pid: u64) -> Option<u64> {
    let req = abi::encode([BLK_OP_GEOMETRY, 0, 0, 0, 0, 0, 0, 0]);
    let msg = Message::new(1, &req).ok()?;
    let deadline = runtime::clock().saturating_add(PROBE_TIMEOUT_TICKS);

    loop {
        match endpoint.send(&msg) {
            Ok(()) => break,
            Err(Error::Ipc(ipc::Error::WouldBlock)) => {
                if runtime::clock() >= deadline {
                    return None;
                }
                if runtime::wait_set(&[endpoint.token()], 10).is_err() {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }

    loop {
        match endpoint.receive() {
            Ok(reply) => {
                if reply.correlation() != 1 || reply.sender() != driver_pid {
                    return None;
                }
                let words = abi::decode(reply.payload()).ok()?;
                return (words[0] == DRIVER_STATUS_OK && words[1] > 0).then_some(words[1]);
            }
            Err(Error::Ipc(ipc::Error::WouldBlock)) => {
                if runtime::clock() >= deadline {
                    return None;
                }
                if runtime::wait_set(&[endpoint.token()], 10).is_err() {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
}

pub(super) fn spawn_and_probe_block_driver(me: u64, driver_id: u64) -> Option<(u64, u64, u64)> {
    let blk_pid = runtime::control([abi::SPAWN, driver_id, 0, 0, 0, 0, 0, 0]).ok()?[0];
    let Ok(pair) = runtime::control([abi::CONNECT, me, blk_pid, 0, 0, 0, 0, 0]) else {
        kill_and_reap(blk_pid);
        return None;
    };
    let (sup_ep, drv_ep) = (pair[0], pair[1]);
    if runtime::control([abi::START, blk_pid, drv_ep, 0, 0, 0, 0, 0]).is_err() {
        let _ = Endpoint::from_bootstrap(sup_ep).close();
        kill_and_reap(blk_pid);
        return None;
    }
    let probe_ep = Endpoint::from_bootstrap(sup_ep);
    let Some(sectors) = probe_blk_geometry(&probe_ep, blk_pid) else {
        let _ = probe_ep.close();
        reap_with_grace(blk_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    };
    Some((blk_pid, sup_ep, sectors))
}

pub(super) fn spawn_and_probe_ramdisk_driver(me: u64) -> Option<(u64, u64)> {
    let dev_info = runtime::control([abi::DEVICE, 0, 0, 0, 0, 0, 0, 0]).ok()?;
    let sectors = dev_info[0];
    if sectors == 0 {
        return None;
    }
    let blk_pid = runtime::control([abi::SPAWN, abi::RAMDISK_DRV, 0, 0, 0, 0, 0, 0]).ok()?[0];
    let Ok(pair) = runtime::control([abi::CONNECT, me, blk_pid, 0, 0, 0, 0, 0]) else {
        kill_and_reap(blk_pid);
        return None;
    };
    let (sup_ep, drv_ep) = (pair[0], pair[1]);
    let rights = u64::from(block_abi::READ | block_abi::WRITE | block_abi::FLUSH);
    let Ok(grant) = runtime::control([abi::BLOCK_GRANT, blk_pid, rights, 0, sectors, 0, 0, 0])
    else {
        let _ = Endpoint::from_bootstrap(sup_ep).close();
        kill_and_reap(blk_pid);
        return None;
    };
    let blk_token = grant[0];
    if runtime::control([abi::START, blk_pid, drv_ep, blk_token, 0, 0, 0, 0]).is_err() {
        let _ = Endpoint::from_bootstrap(sup_ep).close();
        kill_and_reap(blk_pid);
        return None;
    }
    let probe_ep = Endpoint::from_bootstrap(sup_ep);
    if probe_blk_geometry(&probe_ep, blk_pid).is_none() {
        let _ = probe_ep.close();
        reap_with_grace(blk_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    }
    Some((blk_pid, sup_ep))
}

pub(super) fn mount_primary_vfs_on_driver(
    me: u64,
    driver_id: u64,
    blk_pid: u64,
    sup_blk_ep: u64,
) -> Option<VfsStack> {
    let Ok(vfs_spawned) = runtime::control([abi::SPAWN, abi::VFS_SRV, 0, 0, 0, 0, 0, 0]) else {
        let ep = Endpoint::from_bootstrap(sup_blk_ep);
        send_driver_exit(&ep, BLK_OP_EXIT);
        let _ = ep.close();
        reap_with_grace(blk_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    };
    let vfs_pid = vfs_spawned[0];

    let Ok(moved) = runtime::control([
        abi::MOVE_ENDPOINT,
        me,
        sup_blk_ep,
        vfs_pid,
        u64::from(ipc::READ | ipc::WRITE),
        0,
        0,
        0,
    ]) else {
        let ep = Endpoint::from_bootstrap(sup_blk_ep);
        send_driver_exit(&ep, BLK_OP_EXIT);
        let _ = ep.close();
        kill_and_reap(vfs_pid);
        reap_with_grace(blk_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    };
    let vfs_blk_ep = moved[0];

    let Ok(sup_pair) = runtime::control([abi::CONNECT, me, vfs_pid, 0, 0, 0, 0, 0]) else {
        kill_and_reap(vfs_pid);
        reap_with_grace(blk_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    };
    let (sup_vfs_ep, vfs_sup_ep) = (sup_pair[0], sup_pair[1]);

    if runtime::control([
        abi::START,
        vfs_pid,
        vfs_blk_ep,
        blk_pid,
        vfs_sup_ep,
        0,
        0,
        0,
    ])
    .is_err()
    {
        let _ = Endpoint::from_bootstrap(sup_vfs_ep).close();
        kill_and_reap(vfs_pid);
        reap_with_grace(blk_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    }

    let Ok(mut client) = VfsClient::connect(sup_vfs_ep) else {
        kill_and_reap(vfs_pid);
        reap_with_grace(blk_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    };
    if client.statfs("/").is_err() {
        drop(client);
        reap_with_grace(vfs_pid, SHUTDOWN_GRACE_TICKS);
        reap_with_grace(blk_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    }

    Some(VfsStack {
        blk_pid,
        root_driver_id: driver_id,
        fat_blk_pid: None,
        usb_blk_pid: None,
        vfs_pid,
        client,
    })
}

pub(super) fn try_start_primary_vfs(me: u64, driver_id: u64) -> Option<VfsStack> {
    let (blk_pid, sup_blk_ep, _) = spawn_and_probe_block_driver(me, driver_id)?;
    mount_primary_vfs_on_driver(me, driver_id, blk_pid, sup_blk_ep)
}

pub(super) fn try_start_ramdisk_vfs(me: u64) -> Option<VfsStack> {
    let (blk_pid, sup_blk_ep) = spawn_and_probe_ramdisk_driver(me)?;
    mount_primary_vfs_on_driver(me, abi::RAMDISK_DRV, blk_pid, sup_blk_ep)
}

pub(super) fn try_mount_secondary_fat32(me: u64, stack: &mut VfsStack, driver_id: u64) {
    let Some((fat_blk_pid, sup_fat_ep, _)) = spawn_and_probe_block_driver(me, driver_id) else {
        return;
    };
    let Ok(moved) = runtime::control([
        abi::MOVE_ENDPOINT,
        me,
        sup_fat_ep,
        stack.vfs_pid,
        u64::from(ipc::READ | ipc::WRITE),
        0,
        0,
        0,
    ]) else {
        let ep = Endpoint::from_bootstrap(sup_fat_ep);
        send_driver_exit(&ep, BLK_OP_EXIT);
        let _ = ep.close();
        reap_with_grace(fat_blk_pid, SHUTDOWN_GRACE_TICKS);
        return;
    };
    let vfs_fat_ep = moved[0];

    if stack
        .client
        .mount_fat32(vfs_fat_ep, fat_blk_pid, "/mnt/fat")
        .is_ok()
    {
        stack.fat_blk_pid = Some(fat_blk_pid);
    } else {
        reap_with_grace(fat_blk_pid, SHUTDOWN_GRACE_TICKS);
    }
}

pub(super) fn start_vfs_stack(me: u64) -> Option<VfsStack> {
    let candidates = [abi::VIRTIO_BLK_DRV, abi::NVME_DRV, abi::AHCI_DRV];
    let mut primary_idx = None;
    let mut stack = None;
    for (idx, &driver_id) in candidates.iter().enumerate() {
        if let Some(s) = try_start_primary_vfs(me, driver_id) {
            primary_idx = Some(idx);
            stack = Some(s);
            break;
        }
    }
    if stack.is_none() {
        // Live ISO fallback: mount `/` from the Limine-loaded RAM disk module and leave
        // all physical/virtual disks unclaimed so `/bin/installer.elf` can partition them.
        return try_start_ramdisk_vfs(me);
    }
    let mut stack = stack?;
    let primary_idx = primary_idx?;
    for (idx, &driver_id) in candidates.iter().enumerate() {
        if idx == primary_idx {
            continue;
        }
        try_mount_secondary_fat32(me, &mut stack, driver_id);
        if stack.fat_blk_pid.is_some() {
            break;
        }
    }
    Some(stack)
}

pub(super) fn start_rbus_broker(me: u64, vfs: &mut VfsStack) -> Option<RBusStack> {
    let rbus_pid = runtime::control([abi::SPAWN, abi::RBUS_BROKER, 0, 0, 0, 0, 0, 0]).ok()?[0];

    let Ok(vfs_pair) = runtime::control([abi::CONNECT, vfs.vfs_pid, rbus_pid, 0, 0, 0, 0, 0])
    else {
        kill_and_reap(rbus_pid);
        return None;
    };
    let (vfs_rbus_ep, rbus_vfs_ep) = (vfs_pair[0], vfs_pair[1]);

    if vfs
        .client
        .add_client(vfs_rbus_ep, rbus_pid, VfsRights::ALL, "/")
        .is_err()
    {
        let _ = runtime::control([abi::CLOSE_ENDPOINT, vfs.vfs_pid, vfs_rbus_ep, 0, 0, 0, 0, 0]);
        kill_and_reap(rbus_pid);
        return None;
    }

    let Ok(sup_pair) = runtime::control([abi::CONNECT, me, rbus_pid, 0, 0, 0, 0, 0]) else {
        kill_and_reap(rbus_pid);
        return None;
    };
    let (sup_rbus_ep, rbus_primary_ep) = (sup_pair[0], sup_pair[1]);

    if runtime::control([
        abi::START,
        rbus_pid,
        rbus_vfs_ep,
        rbus_primary_ep,
        me,
        0,
        0,
        0,
    ])
    .is_err()
    {
        let _ = Endpoint::from_bootstrap(sup_rbus_ep).close();
        kill_and_reap(rbus_pid);
        return None;
    }

    let Ok(mut client) = RBusClient::connect(sup_rbus_ep) else {
        kill_and_reap(rbus_pid);
        return None;
    };
    if client.list().is_err() {
        drop(client);
        reap_with_grace(rbus_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    }

    Some(RBusStack { rbus_pid, client })
}

pub(super) fn probe_driver_info_words(endpoint: &Endpoint, driver_pid: u64) -> Option<[u64; 8]> {
    let req = abi::encode([DRIVER_OP_INFO, 0, 0, 0, 0, 0, 0, 0]);
    let msg = Message::new(1, &req).ok()?;
    let deadline = runtime::clock().saturating_add(PROBE_TIMEOUT_TICKS);

    loop {
        match endpoint.send(&msg) {
            Ok(()) => break,
            Err(Error::Ipc(ipc::Error::WouldBlock)) => {
                if runtime::clock() >= deadline {
                    return None;
                }
                if runtime::wait_set(&[endpoint.token()], 10).is_err() {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }

    loop {
        match endpoint.receive() {
            Ok(reply) => {
                if reply.correlation() != 1 || reply.sender() != driver_pid {
                    return None;
                }
                let words = abi::decode(reply.payload()).ok()?;
                return (words[0] == DRIVER_STATUS_OK).then_some(words);
            }
            Err(Error::Ipc(ipc::Error::WouldBlock)) => {
                if runtime::clock() >= deadline {
                    return None;
                }
                if runtime::wait_set(&[endpoint.token()], 10).is_err() {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
}

pub(super) fn probe_driver_info(endpoint: &Endpoint, driver_pid: u64) -> bool {
    probe_driver_info_words(endpoint, driver_pid).is_some()
}

pub(super) fn send_driver_exit(endpoint: &Endpoint, exit_op: u64) {
    let req = abi::encode([exit_op, 0, 0, 0, 0, 0, 0, 0]);
    if let Ok(msg) = Message::new(2, &req) {
        let _ = endpoint.send(&msg);
    }
}

pub(super) fn start_mcp_stack(me: u64, rbus: &mut RBusStack) -> Option<McpStack> {
    let vsock_pid =
        runtime::control([abi::SPAWN, abi::VIRTIO_VSOCK_DRV, 0, 0, 0, 0, 0, 0]).ok()?[0];
    let Ok(vsock_pair) = runtime::control([abi::CONNECT, me, vsock_pid, 0, 0, 0, 0, 0]) else {
        kill_and_reap(vsock_pid);
        return None;
    };
    let (sup_vsock_ep, vsock_ep) = (vsock_pair[0], vsock_pair[1]);

    // Start `virtio-vsock-drv` with `client_pid = 0` so supervisor can probe `OP_INFO`
    // and then move the sole private endpoint exclusively to `mcp-adapter`.
    if runtime::control([abi::START, vsock_pid, vsock_ep, 0, 0, 0, 0, 0]).is_err() {
        let _ = Endpoint::from_bootstrap(sup_vsock_ep).close();
        kill_and_reap(vsock_pid);
        return None;
    }

    let probe_ep = Endpoint::from_bootstrap(sup_vsock_ep);
    if !probe_driver_info(&probe_ep, vsock_pid) {
        let _ = probe_ep.close();
        reap_with_grace(vsock_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    }

    let Ok(mcp_spawned) = runtime::control([abi::SPAWN, abi::MCP_ADAPTER, 0, 0, 0, 0, 0, 0]) else {
        send_driver_exit(&probe_ep, VSOCK_OP_EXIT);
        let _ = probe_ep.close();
        reap_with_grace(vsock_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    };
    let mcp_pid = mcp_spawned[0];

    // Move the private `virtio-vsock-drv` endpoint exclusively to `mcp-adapter` without
    // `ipc::TRANSFER` right; supervisor no longer owns `sup_vsock_ep` after transfer succeeds.
    let Ok(moved) = runtime::control([
        abi::MOVE_ENDPOINT,
        me,
        sup_vsock_ep,
        mcp_pid,
        u64::from(ipc::READ | ipc::WRITE),
        0,
        0,
        0,
    ]) else {
        send_driver_exit(&probe_ep, VSOCK_OP_EXIT);
        let _ = probe_ep.close();
        kill_and_reap(mcp_pid);
        reap_with_grace(vsock_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    };
    let mcp_vsock_ep = moved[0];

    let Ok(rbus_pair) = runtime::control([abi::CONNECT, rbus.rbus_pid, mcp_pid, 0, 0, 0, 0, 0])
    else {
        kill_and_reap(mcp_pid);
        reap_with_grace(vsock_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    };
    let (rbus_mcp_ep, mcp_rbus_ep) = (rbus_pair[0], rbus_pair[1]);

    // Strictly unprivileged registration (`is_admin = false`): `mcp-adapter` gets zero
    // ambient authority and must hold explicit `ADR-0002` grants issued by the human shell.
    if rbus
        .client
        .register_client(rbus_mcp_ep, mcp_pid, false)
        .is_err()
    {
        let _ = runtime::control([
            abi::CLOSE_ENDPOINT,
            rbus.rbus_pid,
            rbus_mcp_ep,
            0,
            0,
            0,
            0,
            0,
        ]);
        kill_and_reap(mcp_pid);
        reap_with_grace(vsock_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    }

    if runtime::control([
        abi::START,
        mcp_pid,
        mcp_vsock_ep,
        vsock_pid,
        mcp_rbus_ep,
        0,
        0,
        0,
    ])
    .is_err()
    {
        kill_and_reap(mcp_pid);
        reap_with_grace(vsock_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    }

    bind_app_firewall_role(rbus, mcp_pid, "mcp");

    Some(McpStack { vsock_pid, mcp_pid })
}

pub(super) fn spawn_and_probe_net_driver(me: u64) -> Option<(u64, u64, u64, u64)> {
    for driver_id in [abi::VIRTIO_NET_DRV, abi::E1000E_DRV, abi::RTL8169_DRV] {
        let Ok(spawned) = runtime::control([abi::SPAWN, driver_id, 0, 0, 0, 0, 0, 0]) else {
            continue;
        };
        let pid = spawned[0];
        let Ok(pair) = runtime::control([abi::CONNECT, me, pid, 0, 0, 0, 0, 0]) else {
            kill_and_reap(pid);
            continue;
        };
        let (sup_ep, drv_ep) = (pair[0], pair[1]);
        if runtime::control([abi::START, pid, drv_ep, 0, 0, 0, 0, 0]).is_err() {
            let _ = Endpoint::from_bootstrap(sup_ep).close();
            kill_and_reap(pid);
            continue;
        }
        let probe = Endpoint::from_bootstrap(sup_ep);
        if let Some(words) = probe_driver_info_words(&probe, pid) {
            return Some((pid, sup_ep, driver_id, words[3]));
        }
        let _ = probe.close();
        reap_with_grace(pid, SHUTDOWN_GRACE_TICKS);
    }
    None
}

pub(super) fn close_unused_usb_net(usb_storage: &mut Option<UsbStorageHandle>) {
    if let Some(usb) = usb_storage.as_mut()
        && let Some(nep) = usb.net_ep.take()
    {
        let ep = Endpoint::from_bootstrap(nep);
        send_driver_exit(&ep, NET_OP_EXIT);
        let _ = ep.close();
    }
}

fn probe_optional_rng(me: u64) -> (u64, Option<u64>) {
    let Ok(rng_spawned) = runtime::control([abi::SPAWN, abi::VIRTIO_RNG_DRV, 0, 0, 0, 0, 0, 0])
    else {
        return (0, None);
    };
    let rng_pid = rng_spawned[0];
    let Ok(rng_pair) = runtime::control([abi::CONNECT, me, rng_pid, 0, 0, 0, 0, 0]) else {
        kill_and_reap(rng_pid);
        return (0, None);
    };
    let (sup_rng_ep, rng_ep) = (rng_pair[0], rng_pair[1]);
    if runtime::control([abi::START, rng_pid, rng_ep, 0, 0, 0, 0, 0]).is_err() {
        let _ = Endpoint::from_bootstrap(sup_rng_ep).close();
        kill_and_reap(rng_pid);
        return (0, None);
    }
    let rng_probe = Endpoint::from_bootstrap(sup_rng_ep);
    if !probe_driver_info(&rng_probe, rng_pid) {
        let _ = rng_probe.close();
        reap_with_grace(rng_pid, SHUTDOWN_GRACE_TICKS);
        return (0, None);
    }
    (rng_pid, Some(sup_rng_ep))
}

fn cleanup_optional_rng(rng_pid: u64, sup_rng_ep: Option<u64>) {
    if let Some(ep_h) = sup_rng_ep {
        let ep = Endpoint::from_bootstrap(ep_h);
        send_driver_exit(&ep, RNG_OP_EXIT);
        let _ = ep.close();
    }
    if rng_pid != 0 {
        reap_with_grace(rng_pid, SHUTDOWN_GRACE_TICKS);
    }
}

pub(super) fn start_net_stack(
    me: u64,
    rbus: &mut RBusStack,
    usb_storage: &mut Option<UsbStorageHandle>,
    driver_vm: &mut Option<driver_vm::DriverVmHandle>,
) -> Option<NetStack> {
    // 1. Probe optional VirtIO 1.0 entropy driver (`virtio-rng-drv`, 0x1af4:0x1044).
    //    On bare-metal laptops without `virtio-rng`, `net-srv` uses CPU `RDSEED`/`RDRAND`.
    let (rng_pid, sup_rng_ep) = probe_optional_rng(me);

    // 2. Probe Ethernet NIC driver (`virtio-net-drv`, `e1000e-drv`, `rtl8169-drv`,
    //    USB-Ethernet via `xhci-drv`, or Driver Domain VM L2 bridge via `driver-vm-srv`).
    let mut nic_found = if let Some((pid, ep, id, chip_code)) = spawn_and_probe_net_driver(me) {
        close_unused_usb_net(usb_storage);
        driver_vm::close_unused_driver_vm_net(driver_vm);
        let label = match (id, chip_code) {
            (abi::VIRTIO_NET_DRV, _) => "virtio-net",
            (abi::E1000E_DRV, 1) => "intel-i219",
            (abi::E1000E_DRV, 2) => "intel-i225",
            (abi::E1000E_DRV, _) => "e1000e",
            (abi::RTL8169_DRV, 1) => "rtl8139",
            (abi::RTL8169_DRV, 2) => "rtl8125",
            (abi::RTL8169_DRV, _) => "rtl8169",
            _ => "pci-eth",
        };
        Some((pid, ep, id, label))
    } else {
        None
    };
    if nic_found.is_none()
        && let Some(usb) = usb_storage.as_mut()
        && let Some(sup_usb_net_ep) = usb.net_ep.take()
    {
        let probe = Endpoint::from_bootstrap(sup_usb_net_ep);
        if let Some(words) = probe_driver_info_words(&probe, usb.pid) {
            driver_vm::close_unused_driver_vm_net(driver_vm);
            let label = match words[3] {
                1 => "usb-cdc-ecm",
                2 => "usb-rndis",
                3 => "usb-cdc-ncm",
                4 => "usb-rtl8152",
                5 => "usb-ax88179",
                _ => "usb-eth",
            };
            nic_found = Some((usb.pid, sup_usb_net_ep, abi::XHCI_DRV, label));
        } else {
            send_driver_exit(&probe, NET_OP_EXIT);
            let _ = probe.close();
        }
    }
    if nic_found.is_none() {
        nic_found = driver_vm::take_driver_vm_net(driver_vm);
    }

    let Some((net_drv_pid, sup_net_ep, net_drv_id, net_drv_label)) = nic_found else {
        cleanup_optional_rng(rng_pid, sup_rng_ep);
        return None;
    };
    let net_probe = Endpoint::from_bootstrap(sup_net_ep);
    let net_is_shared_usb = net_drv_id == abi::XHCI_DRV;
    let net_is_shared_driver_vm = net_drv_id == abi::DRIVER_VM_SRV;
    let net_is_shared = net_is_shared_usb || net_is_shared_driver_vm;

    // 3. Spawn isolated `net-srv` (no device capability), move private driver endpoints
    //    exclusively to `net-srv`, and connect `(rbus-broker, net-srv)`.
    let Ok(net_srv_spawned) = runtime::control([abi::SPAWN, abi::NET_SRV, 0, 0, 0, 0, 0, 0]) else {
        send_driver_exit(&net_probe, NET_OP_EXIT);
        let _ = net_probe.close();
        if !net_is_shared {
            reap_with_grace(net_drv_pid, SHUTDOWN_GRACE_TICKS);
        }
        cleanup_optional_rng(rng_pid, sup_rng_ep);
        return None;
    };
    let net_srv_pid = net_srv_spawned[0];

    let Ok(moved_net) = runtime::control([
        abi::MOVE_ENDPOINT,
        me,
        sup_net_ep,
        net_srv_pid,
        u64::from(ipc::READ | ipc::WRITE),
        0,
        0,
        0,
    ]) else {
        send_driver_exit(&net_probe, NET_OP_EXIT);
        let _ = net_probe.close();
        kill_and_reap(net_srv_pid);
        if !net_is_shared {
            reap_with_grace(net_drv_pid, SHUTDOWN_GRACE_TICKS);
        }
        cleanup_optional_rng(rng_pid, sup_rng_ep);
        return None;
    };
    let net_srv_net_ep = moved_net[0];

    let net_srv_rng_ep = if let Some(rng_ep_h) = sup_rng_ep {
        let Ok(moved_rng) = runtime::control([
            abi::MOVE_ENDPOINT,
            me,
            rng_ep_h,
            net_srv_pid,
            u64::from(ipc::READ | ipc::WRITE),
            0,
            0,
            0,
        ]) else {
            kill_and_reap(net_srv_pid);
            if !net_is_shared {
                reap_with_grace(net_drv_pid, SHUTDOWN_GRACE_TICKS);
            }
            cleanup_optional_rng(rng_pid, Some(rng_ep_h));
            return None;
        };
        moved_rng[0]
    } else {
        0
    };

    let Ok(rbus_pair) = runtime::control([abi::CONNECT, rbus.rbus_pid, net_srv_pid, 0, 0, 0, 0, 0])
    else {
        kill_and_reap(net_srv_pid);
        if !net_is_shared {
            reap_with_grace(net_drv_pid, SHUTDOWN_GRACE_TICKS);
        }
        cleanup_optional_rng(rng_pid, None);
        return None;
    };
    let (rbus_net_ep, net_srv_client_ep) = (rbus_pair[0], rbus_pair[1]);

    if runtime::control([
        abi::START,
        net_srv_pid,
        net_srv_net_ep,
        net_srv_rng_ep,
        net_srv_client_ep,
        0,
        0,
        0,
    ])
    .is_err()
    {
        let _ = runtime::control([
            abi::CLOSE_ENDPOINT,
            rbus.rbus_pid,
            rbus_net_ep,
            0,
            0,
            0,
            0,
            0,
        ]);
        kill_and_reap(net_srv_pid);
        if !net_is_shared {
            reap_with_grace(net_drv_pid, SHUTDOWN_GRACE_TICKS);
        }
        cleanup_optional_rng(rng_pid, None);
        return None;
    }

    // 4. Attach `net-srv` to `rbus-broker` via admin `broker.attach_net`.
    let attach_req = CallRequest {
        service: String::from("broker"),
        action: String::from("attach_net"),
        resource: String::from("service:net"),
        args: vec![
            (String::from("endpoint"), Value::U64(rbus_net_ep)),
            (String::from("pid"), Value::U64(net_srv_pid)),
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
            rbus_net_ep,
            0,
            0,
            0,
            0,
            0,
        ]);
        kill_and_reap(net_srv_pid);
        if !net_is_shared {
            reap_with_grace(net_drv_pid, SHUTDOWN_GRACE_TICKS);
        }
        cleanup_optional_rng(rng_pid, None);
        return None;
    }

    Some(NetStack {
        rng_pid,
        net_drv_pid,
        net_drv_id,
        net_drv_label,
        net_srv_pid,
    })
}

fn close_opt_ep(ep: Option<u64>) {
    if let Some(h) = ep {
        let _ = Endpoint::from_bootstrap(h).close();
    }
}

/// Spawns and probes one input driver; `Err` carries its exit code when known.
fn probe_one_input_driver(
    me: u64,
    driver_id: u64,
    allow_zero_devices: bool,
) -> Result<InputDriverProbe, Option<u64>> {
    let input_pid =
        runtime::control([abi::SPAWN, driver_id, 0, 0, 0, 0, 0, 0]).map_err(|_| None)?[0];
    let Ok(pair) = runtime::control([abi::CONNECT, me, input_pid, 0, 0, 0, 0, 0]) else {
        kill_and_reap(input_pid);
        return Err(None);
    };
    let (sup_ep, drv_ep) = (pair[0], pair[1]);

    let (sup_blk_ep, drv_blk_ep, sup_net_ep, drv_net_ep, sup_audio_ep, drv_audio_ep) =
        if driver_id == abi::XHCI_DRV {
            let (sb, db) = runtime::control([abi::CONNECT, me, input_pid, 0, 0, 0, 0, 0])
                .map_or((None, 0), |p| (Some(p[0]), p[1]));
            let (sn, dn) = runtime::control([abi::CONNECT, me, input_pid, 0, 0, 0, 0, 0])
                .map_or((None, 0), |p| (Some(p[0]), p[1]));
            let (sa, da) = runtime::control([abi::CONNECT, me, input_pid, 0, 0, 0, 0, 0])
                .map_or((None, 0), |p| (Some(p[0]), p[1]));
            (sb, db, sn, dn, sa, da)
        } else {
            (None, 0, None, 0, None, 0)
        };
    let packed_aux = ((drv_audio_ep & 0xFFFF) << 48)
        | ((drv_net_ep & 0xFFFF) << 32)
        | (drv_blk_ep & 0xFFFF_FFFF);

    // Start with `client_pid = 0` so supervisor can probe `DRIVER_OP_INFO` and then move
    // the private endpoint exclusively to `compositor`.
    if runtime::control([abi::START, input_pid, drv_ep, 0, packed_aux, 0, 0, 0]).is_err() {
        let _ = Endpoint::from_bootstrap(sup_ep).close();
        close_opt_ep(sup_blk_ep);
        close_opt_ep(sup_net_ep);
        close_opt_ep(sup_audio_ep);
        kill_and_reap(input_pid);
        return Err(None);
    }

    let probe_ep = Endpoint::from_bootstrap(sup_ep);
    if let Some(words) = probe_driver_info_words(&probe_ep, input_pid)
        && (allow_zero_devices || words[1] > 0)
    {
        return Ok(InputDriverProbe {
            pid: input_pid,
            driver_id,
            sup_ep,
            usb_block_ep: sup_blk_ep,
            usb_net_ep: sup_net_ep,
            usb_audio_ep: sup_audio_ep,
        });
    }
    send_driver_exit(&probe_ep, INPUT_OP_EXIT);
    let _ = probe_ep.close();
    close_opt_ep(sup_blk_ep);
    close_opt_ep(sup_net_ep);
    close_opt_ep(sup_audio_ep);
    Err(reap_exit_code(input_pid, SHUTDOWN_GRACE_TICKS))
}

/// Starts every working input driver. The second value is the touchpad driver's exit code when
/// it gave up, so the live installer can show why a laptop pad is dead.
pub(super) fn start_input_drivers(me: u64) -> (Vec<InputDriverProbe>, Option<u64>) {
    // Prefer paravirtualized VirtIO input exclusively when present (QEMU/VM CI fast path).
    if let Ok(virtio) = probe_one_input_driver(me, abi::VIRTIO_INPUT_DRV, false) {
        return (vec![virtio], None);
    }
    // Bare-metal PC/laptop: collect every working input driver concurrently (up to 3).
    let mut probes = Vec::with_capacity(3);
    let mut touchpad_exit = None;
    for (driver_id, allow_zero) in [
        (abi::XHCI_DRV, true),
        (abi::I2C_HID_DRV, false),
        (abi::PS2_DRV, false),
    ] {
        match probe_one_input_driver(me, driver_id, allow_zero) {
            Ok(probe) => probes.push(probe),
            Err(exit) if driver_id == abi::I2C_HID_DRV => touchpad_exit = exit,
            Err(_) => {}
        }
    }
    (probes, touchpad_exit)
}

pub(super) fn start_usb_storage_driver(me: u64) -> Option<UsbStorageHandle> {
    let Ok(spawned) = runtime::control([abi::SPAWN, abi::XHCI_DRV, 0, 0, 0, 0, 0, 0]) else {
        return None;
    };
    let xhci_pid = spawned[0];
    let Ok(ctrl_pair) = runtime::control([abi::CONNECT, me, xhci_pid, 0, 0, 0, 0, 0]) else {
        kill_and_reap(xhci_pid);
        return None;
    };
    let (sup_ctrl_ep, drv_ctrl_ep) = (ctrl_pair[0], ctrl_pair[1]);
    let Ok(blk_pair) = runtime::control([abi::CONNECT, me, xhci_pid, 0, 0, 0, 0, 0]) else {
        let _ = Endpoint::from_bootstrap(sup_ctrl_ep).close();
        kill_and_reap(xhci_pid);
        return None;
    };
    let (sup_blk_ep, drv_blk_ep) = (blk_pair[0], blk_pair[1]);
    let (sup_net_ep, drv_net_ep) =
        match runtime::control([abi::CONNECT, me, xhci_pid, 0, 0, 0, 0, 0]) {
            Ok(npair) => (Some(npair[0]), npair[1]),
            Err(_) => (None, 0),
        };
    let (sup_audio_ep, drv_audio_ep) =
        match runtime::control([abi::CONNECT, me, xhci_pid, 0, 0, 0, 0, 0]) {
            Ok(apair) => (Some(apair[0]), apair[1]),
            Err(_) => (None, 0),
        };
    let packed_aux = ((drv_audio_ep & 0xFFFF) << 48)
        | ((drv_net_ep & 0xFFFF) << 32)
        | (drv_blk_ep & 0xFFFF_FFFF);

    if runtime::control([abi::START, xhci_pid, drv_ctrl_ep, 0, packed_aux, 0, 0, 0]).is_err() {
        let _ = Endpoint::from_bootstrap(sup_ctrl_ep).close();
        let _ = Endpoint::from_bootstrap(sup_blk_ep).close();
        close_opt_ep(sup_net_ep);
        close_opt_ep(sup_audio_ep);
        kill_and_reap(xhci_pid);
        return None;
    }

    let ctrl_ep = Endpoint::from_bootstrap(sup_ctrl_ep);
    if probe_driver_info_words(&ctrl_ep, xhci_pid).is_some() {
        return Some(UsbStorageHandle {
            pid: xhci_pid,
            ctrl_ep: Some(ctrl_ep),
            block_ep: Some(sup_blk_ep),
            net_ep: sup_net_ep,
            audio_ep: sup_audio_ep,
            last_poll_tick: 0,
        });
    }
    let _ = ctrl_ep.close();
    let _ = Endpoint::from_bootstrap(sup_blk_ep).close();
    close_opt_ep(sup_net_ep);
    close_opt_ep(sup_audio_ep);
    reap_with_grace(xhci_pid, SHUTDOWN_GRACE_TICKS);
    None
}

pub(super) fn poll_usb_hotplug(
    me: u64,
    usb_storage: &mut Option<UsbStorageHandle>,
    vfs: &mut VfsStack,
    rbus: Option<&mut RBusStack>,
    notify_desktop: bool,
    force: bool,
) {
    let Some(usb) = usb_storage.as_mut() else {
        return;
    };
    let Some(sup_blk_ep) = usb.block_ep else {
        return;
    };
    let now = runtime::clock();
    if !force && now.saturating_sub(usb.last_poll_tick) < USB_HOTPLUG_POLL_TICKS {
        return;
    }
    usb.last_poll_tick = now;

    let probe_ep = Endpoint::from_bootstrap(sup_blk_ep);
    let Some(sectors) = probe_blk_geometry(&probe_ep, usb.pid) else {
        return;
    };

    let _ = vfs.client.mkdir("/mnt");
    let _ = vfs.client.mkdir("/mnt/usb");

    let Ok(moved) = runtime::control([
        abi::MOVE_ENDPOINT,
        me,
        sup_blk_ep,
        vfs.vfs_pid,
        u64::from(ipc::READ | ipc::WRITE),
        0,
        0,
        0,
    ]) else {
        return;
    };
    usb.block_ep = None;
    let vfs_usb_ep = moved[0];

    if vfs
        .client
        .mount_fat32(vfs_usb_ep, usb.pid, "/mnt/usb")
        .is_ok()
    {
        vfs.usb_blk_pid = Some(usb.pid);
        if let Some(rbus_stack) = rbus {
            set_usb_mounted_status(rbus_stack, true);
            if notify_desktop {
                let kib = sectors / 2;
                let size_label = if kib >= 1024 {
                    format!("{} MiB", kib / 1024)
                } else {
                    format!("{kib} KiB")
                };
                notify_desktop_toast(
                    rbus_stack,
                    "USB Drive Mounted",
                    &format!("/mnt/usb ({size_label} FAT32 ready)"),
                );
            }
        }
    }
}

pub(super) fn teardown_input_probe(probe: InputDriverProbe) {
    let ep = Endpoint::from_bootstrap(probe.sup_ep);
    send_driver_exit(&ep, INPUT_OP_EXIT);
    let _ = ep.close();
    close_opt_ep(probe.usb_block_ep);
    close_opt_ep(probe.usb_net_ep);
    close_opt_ep(probe.usb_audio_ep);
    if probe.driver_id != abi::DRIVER_VM_SRV {
        reap_with_grace(probe.pid, SHUTDOWN_GRACE_TICKS);
    }
}

fn cleanup_failed_compositor(
    rbus_pid: u64,
    rbus_ui_ep: u64,
    comp_pid: u64,
    gpu_drv_pid: Option<u64>,
    input_drivers: Vec<ActiveInputDriver>,
) {
    let _ = runtime::control([abi::CLOSE_ENDPOINT, rbus_pid, rbus_ui_ep, 0, 0, 0, 0, 0]);
    kill_and_reap(comp_pid);
    if let Some(gpu_pid) = gpu_drv_pid {
        reap_with_grace(gpu_pid, SHUTDOWN_GRACE_TICKS);
    }
    for inp in input_drivers {
        if inp.driver_id != abi::DRIVER_VM_SRV {
            reap_with_grace(inp.pid, SHUTDOWN_GRACE_TICKS);
        }
    }
}

pub(super) fn start_gpu_driver(me: u64) -> Option<(u64, u64)> {
    let Ok(spawned) = runtime::control([abi::SPAWN, abi::VIRTIO_GPU_DRV, 0, 0, 0, 0, 0, 0]) else {
        return None;
    };
    let gpu_pid = spawned[0];
    let Ok(pair) = runtime::control([abi::CONNECT, me, gpu_pid, 0, 0, 0, 0, 0]) else {
        kill_and_reap(gpu_pid);
        return None;
    };
    let (sup_ep, drv_ep) = (pair[0], pair[1]);
    if runtime::control([abi::START, gpu_pid, drv_ep, 0, 0, 0, 0, 0]).is_err() {
        let _ = Endpoint::from_bootstrap(sup_ep).close();
        kill_and_reap(gpu_pid);
        return None;
    }
    let probe_ep = Endpoint::from_bootstrap(sup_ep);
    if probe_driver_info(&probe_ep, gpu_pid) {
        return Some((gpu_pid, sup_ep));
    }
    let _ = probe_ep.close();
    reap_with_grace(gpu_pid, SHUTDOWN_GRACE_TICKS);
    None
}

pub(super) fn teardown_gpu_probe(gpu_pid: u64, sup_ep: u64) {
    let ep = Endpoint::from_bootstrap(sup_ep);
    send_driver_exit(&ep, GPU_OP_EXIT);
    let _ = ep.close();
    reap_with_grace(gpu_pid, SHUTDOWN_GRACE_TICKS);
}

pub(super) fn start_compositor(
    me: u64,
    rbus: &mut RBusStack,
    input_drvs: Vec<InputDriverProbe>,
    gpu_drv: Option<(u64, u64)>,
) -> Option<CompositorStack> {
    let Ok(spawned) = runtime::control([abi::SPAWN, abi::COMPOSITOR, 0, 0, 0, 0, 0, 0]) else {
        for probe in input_drvs {
            teardown_input_probe(probe);
        }
        if let Some((gpu_pid, sup_ep)) = gpu_drv {
            teardown_gpu_probe(gpu_pid, sup_ep);
        }
        return None;
    };
    let comp_pid = spawned[0];
    let Ok(pair) = runtime::control([abi::CONNECT, rbus.rbus_pid, comp_pid, 0, 0, 0, 0, 0]) else {
        for probe in input_drvs {
            teardown_input_probe(probe);
        }
        if let Some((gpu_pid, sup_ep)) = gpu_drv {
            teardown_gpu_probe(gpu_pid, sup_ep);
        }
        kill_and_reap(comp_pid);
        return None;
    };
    let (rbus_ui_ep, comp_ep) = (pair[0], pair[1]);

    let mut comp_input_eps = [0u64; 3];
    let mut input_drivers: Vec<ActiveInputDriver> = Vec::new();
    for probe in input_drvs {
        if input_drivers.len() >= 3 {
            teardown_input_probe(probe);
            continue;
        }
        match runtime::control([
            abi::MOVE_ENDPOINT,
            me,
            probe.sup_ep,
            comp_pid,
            u64::from(ipc::READ | ipc::WRITE),
            0,
            0,
            0,
        ]) {
            Ok(moved) => {
                comp_input_eps[input_drivers.len()] = moved[0];
                input_drivers.push(ActiveInputDriver {
                    pid: probe.pid,
                    driver_id: probe.driver_id,
                });
            }
            Err(_) => teardown_input_probe(probe),
        }
    }

    let (comp_gpu_ep, gpu_drv_pid) = match gpu_drv {
        Some((gpu_pid, sup_ep)) => match runtime::control([
            abi::MOVE_ENDPOINT,
            me,
            sup_ep,
            comp_pid,
            u64::from(ipc::READ | ipc::WRITE),
            0,
            0,
            0,
        ]) {
            Ok(moved) => (moved[0], Some(gpu_pid)),
            Err(_) => {
                teardown_gpu_probe(gpu_pid, sup_ep);
                (0, None)
            }
        },
        None => (0, None),
    };

    let packed_driver_eps = (comp_input_eps[0] & 0xFFFF)
        | ((comp_input_eps[1] & 0xFFFF) << 16)
        | ((comp_gpu_ep & 0xFFFF) << 32)
        | ((comp_input_eps[2] & 0xFFFF) << 48);

    if runtime::control([
        abi::START,
        comp_pid,
        comp_ep,
        rbus.rbus_pid,
        packed_driver_eps,
        0,
        0,
        0,
    ])
    .is_err()
    {
        cleanup_failed_compositor(
            rbus.rbus_pid,
            rbus_ui_ep,
            comp_pid,
            gpu_drv_pid,
            input_drivers,
        );
        return None;
    }

    let attach_req = CallRequest {
        service: String::from("broker"),
        action: String::from("attach_ui"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("endpoint"), Value::U64(rbus_ui_ep)),
            (String::from("pid"), Value::U64(comp_pid)),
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
        cleanup_failed_compositor(
            rbus.rbus_pid,
            rbus_ui_ep,
            comp_pid,
            gpu_drv_pid,
            input_drivers,
        );
        return None;
    }

    Some(CompositorStack {
        compositor_pid: comp_pid,
        input_drivers,
        gpu_drv_pid,
    })
}

pub(super) fn attach_audio_endpoint_to_rbus(
    me: u64,
    rbus: &mut RBusStack,
    sup_ep: u64,
    snd_pid: u64,
    shared: bool,
) -> bool {
    let probe_ep = Endpoint::from_bootstrap(sup_ep);
    let Ok(moved) = runtime::control([
        abi::MOVE_ENDPOINT,
        me,
        sup_ep,
        rbus.rbus_pid,
        u64::from(ipc::READ | ipc::WRITE),
        0,
        0,
        0,
    ]) else {
        send_driver_exit(&probe_ep, SND_OP_EXIT);
        let _ = probe_ep.close();
        if !shared {
            reap_with_grace(snd_pid, SHUTDOWN_GRACE_TICKS);
        }
        return false;
    };
    let rbus_audio_ep = moved[0];

    let attach_req = CallRequest {
        service: String::from("broker"),
        action: String::from("attach_audio"),
        resource: String::from("service:audio"),
        args: vec![
            (String::from("endpoint"), Value::U64(rbus_audio_ep)),
            (String::from("pid"), Value::U64(snd_pid)),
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
            rbus_audio_ep,
            0,
            0,
            0,
            0,
            0,
        ]);
        if !shared {
            kill_and_reap(snd_pid);
        }
        return false;
    }
    true
}

pub(super) fn close_unused_usb_audio(usb_storage: &mut Option<UsbStorageHandle>) {
    if let Some(usb) = usb_storage.as_mut()
        && let Some(unused_ep) = usb.audio_ep.take()
    {
        let ep = Endpoint::from_bootstrap(unused_ep);
        send_driver_exit(&ep, SND_OP_EXIT);
        let _ = ep.close();
    }
}

pub(super) fn start_native_audio_driver(me: u64, rbus: &mut RBusStack) -> Option<(u64, u64)> {
    for driver_id in [abi::VIRTIO_SND_DRV, abi::HDA_DRV] {
        let Ok(spawned) = runtime::control([abi::SPAWN, driver_id, 0, 0, 0, 0, 0, 0]) else {
            continue;
        };
        let snd_pid = spawned[0];
        let Ok(pair) = runtime::control([abi::CONNECT, me, snd_pid, 0, 0, 0, 0, 0]) else {
            kill_and_reap(snd_pid);
            continue;
        };
        let (sup_ep, drv_ep) = (pair[0], pair[1]);

        if runtime::control([abi::START, snd_pid, drv_ep, 0, 0, 0, 0, 0]).is_err() {
            let _ = Endpoint::from_bootstrap(sup_ep).close();
            kill_and_reap(snd_pid);
            continue;
        }
        let probe_ep = Endpoint::from_bootstrap(sup_ep);
        if !probe_driver_info(&probe_ep, snd_pid) {
            let _ = probe_ep.close();
            reap_with_grace(snd_pid, SHUTDOWN_GRACE_TICKS);
            continue;
        }
        if attach_audio_endpoint_to_rbus(me, rbus, sup_ep, snd_pid, false) {
            return Some((snd_pid, driver_id));
        }
    }
    None
}

pub(super) fn start_fallback_audio_driver(
    me: u64,
    rbus: &mut RBusStack,
    usb_storage: &mut Option<UsbStorageHandle>,
    driver_vm: &mut Option<driver_vm::DriverVmHandle>,
) -> Option<(u64, u64)> {
    // Fallback 1: USB Audio Class 1.0 (`UAC 1.0`) endpoint hosted by `xhci-drv`.
    if let Some(usb) = usb_storage.as_mut()
        && let Some(sup_usb_audio_ep) = usb.audio_ep.take()
    {
        let probe = Endpoint::from_bootstrap(sup_usb_audio_ep);
        if let Some(words) = probe_driver_info_words(&probe, usb.pid)
            && words[1] > 0
            && attach_audio_endpoint_to_rbus(me, rbus, sup_usb_audio_ep, usb.pid, true)
        {
            driver_vm::close_unused_driver_vm_audio(driver_vm);
            return Some((usb.pid, abi::XHCI_DRV));
        }
        send_driver_exit(&probe, SND_OP_EXIT);
        let _ = probe.close();
    }
    // Fallback 2: Isolated Linux Audio-Domain endpoint hosted by `driver-vm-srv`.
    driver_vm::take_driver_vm_audio(me, rbus, driver_vm)
}

pub(super) fn start_audio_driver(
    me: u64,
    rbus: &mut RBusStack,
    usb_storage: &mut Option<UsbStorageHandle>,
    driver_vm: &mut Option<driver_vm::DriverVmHandle>,
) -> Option<(u64, u64)> {
    if let Some(native) = start_native_audio_driver(me, rbus) {
        close_unused_usb_audio(usb_storage);
        driver_vm::close_unused_driver_vm_audio(driver_vm);
        return Some(native);
    }
    start_fallback_audio_driver(me, rbus, usb_storage, driver_vm)
}

/// PCI RAID class (`01:04`) used by Intel VMD / RST storage remapping.
const PCI_CLASS_STORAGE: u8 = 0x01;
const PCI_SUBCLASS_RAID: u8 = 0x04;
const PCI_VENDOR_INTEL: u16 = 0x8086;

/// True when Intel VMD/RST owns the storage bus. NVMe drives behind it are absent from
/// normal PCI enumeration, so "no disks" then means a firmware setting, not a missing SSD.
fn intel_vmd_present() -> bool {
    rustic_sdk::hw::list_pci_devices().is_ok_and(|devices| {
        devices.iter().any(|dev| {
            dev.vendor_id == PCI_VENDOR_INTEL
                && dev.class == PCI_CLASS_STORAGE
                && dev.subclass == PCI_SUBCLASS_RAID
        })
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn publish_live_hardware_inventory(
    me: u64,
    root_driver_id: u64,
    rbus: &mut RBusStack,
    net_drv_id: Option<u64>,
    audio_drv_id: Option<u64>,
    input_drv_ids: &[u64],
    touchpad_exit: Option<u64>,
    driver_vm: Option<&driver_vm::DriverVmHandle>,
) {
    let mut disks_csv = String::new();
    let mut disk_gpt_csv = String::new();
    for driver_id in [abi::AHCI_DRV, abi::NVME_DRV, abi::VIRTIO_BLK_DRV] {
        if driver_id == root_driver_id {
            continue;
        }
        if let Some((blk_pid, sup_ep, sectors)) = spawn_and_probe_block_driver(me, driver_id) {
            let ep = Endpoint::from_bootstrap(sup_ep);
            let gpt = super::disk_probe::probe_disk_gpt(&ep, blk_pid, sectors);
            send_driver_exit(&ep, BLK_OP_EXIT);
            let _ = ep.close();
            reap_with_grace(blk_pid, SHUTDOWN_GRACE_TICKS);
            let drv = driver_short_name(driver_id);
            driver_vm::append_probed_disk_csv(
                &mut disks_csv,
                &mut disk_gpt_csv,
                drv,
                sectors,
                &gpt,
            );
        }
    }
    if let Some((sectors, gpt)) = driver_vm::probe_driver_vm_disk(driver_vm) {
        driver_vm::append_probed_disk_csv(
            &mut disks_csv,
            &mut disk_gpt_csv,
            "driver-vm",
            sectors,
            &gpt,
        );
    }
    let mut input_csv = String::new();
    for (idx, &id) in input_drv_ids.iter().enumerate() {
        if idx > 0 {
            input_csv.push(',');
        }
        input_csv.push_str(driver_short_name(id));
    }
    let input_label = if input_csv.is_empty() {
        "none"
    } else {
        input_csv.as_str()
    };
    let summary = format!(
        "live=1\n\
         disks={disks_csv}\n\
         disk_gpt={disk_gpt_csv}\n\
         vmd={}\n\
         net_drv={}\n\
         audio_drv={}\n\
         input_drv={input_label}\n\
         touchpad_err={}\n",
        u8::from(intel_vmd_present()),
        net_drv_id.map_or("none", driver_short_name),
        audio_drv_id.map_or("none", driver_short_name),
        touchpad_exit.unwrap_or(0),
    );
    let req = CallRequest {
        service: String::from("sys"),
        action: String::from("set_hw"),
        resource: String::from("service:sys"),
        args: vec![(String::from("summary"), Value::Str(summary))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let _ = rbus.client.call(&req);
}

pub(super) fn start_llm_bridge(me: u64, rbus: &mut RBusStack) -> Option<u64> {
    let Ok(spawned) = runtime::control([abi::SPAWN, abi::VIRTIO_VSOCK_DRV, 0, 0, 0, 0, 0, 0])
    else {
        return None;
    };
    let llm_pid = spawned[0];
    let Ok(pair) = runtime::control([abi::CONNECT, me, llm_pid, 0, 0, 0, 0, 0]) else {
        kill_and_reap(llm_pid);
        return None;
    };
    let (sup_ep, drv_ep) = (pair[0], pair[1]);

    if runtime::control([abi::START, llm_pid, drv_ep, 0, LLM_VSOCK_PORT, 0, 0, 0]).is_err() {
        let _ = Endpoint::from_bootstrap(sup_ep).close();
        kill_and_reap(llm_pid);
        return None;
    }
    let probe_ep = Endpoint::from_bootstrap(sup_ep);
    if !probe_driver_info(&probe_ep, llm_pid) {
        let _ = probe_ep.close();
        reap_with_grace(llm_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    }

    let Ok(moved) = runtime::control([
        abi::MOVE_ENDPOINT,
        me,
        sup_ep,
        rbus.rbus_pid,
        u64::from(ipc::READ | ipc::WRITE),
        0,
        0,
        0,
    ]) else {
        send_driver_exit(&probe_ep, VSOCK_OP_EXIT);
        let _ = probe_ep.close();
        reap_with_grace(llm_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    };
    let rbus_llm_ep = moved[0];

    let attach_req = CallRequest {
        service: String::from("broker"),
        action: String::from("attach_llm"),
        resource: String::from("service:llm"),
        args: vec![
            (String::from("endpoint"), Value::U64(rbus_llm_ep)),
            (String::from("pid"), Value::U64(llm_pid)),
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
            rbus_llm_ep,
            0,
            0,
            0,
            0,
            0,
        ]);
        kill_and_reap(llm_pid);
        return None;
    }

    Some(llm_pid)
}
