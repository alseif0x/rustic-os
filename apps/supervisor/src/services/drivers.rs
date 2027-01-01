// SPDX-License-Identifier: Apache-2.0
//! Ring-3 driver probing, VFS/RBus/MCP/Net/Input/GPU/Audio bring-up, and USB hotplug.

use alloc::{format, string::String, vec, vec::Vec};

use rustic_sdk::{
    abi::{ipc, runtime as abi},
    ipc::Endpoint,
    rbus::{CallRequest, RBusClient, Value},
    runtime,
    vfs::{VfsClient, VfsRights},
};

use super::desktop::notify_desktop_toast;
pub(super) use super::driver_probe::{
    cleanup_optional_rng, close_unused_usb_net, probe_blk_geometry, probe_driver_info,
    probe_driver_info_words, probe_optional_rng, publish_live_hardware_inventory, send_driver_exit,
    spawn_and_probe_block_driver, spawn_and_probe_net_driver, spawn_and_probe_ramdisk_driver,
    start_gpu_driver, start_input_drivers, start_usb_storage_driver, teardown_gpu_probe,
    teardown_input_probe,
};
#[cfg(feature = "mcp-adapter")]
use super::launchers::bind_app_firewall_role;
use super::*;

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
    let (root_driver_id, mut stack) = crate::control::select_primary_rootfs_driver(|driver_id| {
        if driver_id == abi::RAMDISK_DRV {
            try_start_ramdisk_vfs(me)
        } else {
            try_start_primary_vfs(me, driver_id)
        }
    })?;
    if root_driver_id == abi::RAMDISK_DRV {
        // Live ISO/USB session: mount `/` from the Limine-loaded RAM disk module and
        // leave all physical/virtual disks unclaimed so `/bin/installer.elf` and
        // `/bin/install-gui.elf` can inspect or reinstall onto them even when an older
        // RusticOS installation already exists on NVMe/AHCI/VirtIO.
        return Some(stack);
    }
    for driver_id in crate::control::DISK_BLOCK_CANDIDATES {
        if driver_id == root_driver_id {
            continue;
        }
        try_mount_secondary_fat32(me, &mut stack, driver_id);
        if stack.fat_blk_pid.is_some() {
            break;
        }
    }
    Some(stack)
}

pub(super) fn reap_with_grace(pid: u64, grace_ticks: u64) {
    let deadline = runtime::clock().saturating_add(grace_ticks);
    while !try_reap(pid) {
        if runtime::clock() >= deadline {
            kill_and_reap(pid);
            break;
        }
        let _ = runtime::clock();
    }
}

/// Reaps `pid` like [`reap_with_grace`], returning its exit code if it ended by itself.
pub(super) fn reap_exit_code(pid: u64, grace_ticks: u64) -> Option<u64> {
    let deadline = runtime::clock().saturating_add(grace_ticks);
    loop {
        match runtime::control([abi::REAP, pid, 0, 0, 0, 0, 0, 0]) {
            Ok(words) => return Some(words[1]),
            Err(abi::Error::NotFound) => return None,
            Err(_) if runtime::clock() >= deadline => {
                kill_and_reap(pid);
                return None;
            }
            Err(_) => {}
        }
    }
}

pub(super) fn try_reap(pid: u64) -> bool {
    match runtime::control([abi::REAP, pid, 0, 0, 0, 0, 0, 0]) {
        Ok(_) | Err(abi::Error::NotFound) => true,
        Err(_) => false,
    }
}

pub(super) fn kill_and_reap(pid: u64) {
    let _ = runtime::control([abi::KILL, pid, 0, 0, 0, 0, 0, 0]);
    let _ = runtime::control([abi::REAP, pid, 0, 0, 0, 0, 0, 0]);
}

pub(super) fn reap_remaining(me: u64) {
    let Ok(info) = runtime::control([abi::INFO, 0, 0, 0, 0, 0, 0, 0]) else {
        return;
    };
    let capacity = info[3].min(256);
    for slot in 0..capacity {
        let Ok(proc_info) = runtime::control([abi::PROCESS, slot, 0, 0, 0, 0, 0, 0]) else {
            continue;
        };
        let pid = proc_info[0];
        if pid != 0 && pid != me {
            kill_and_reap(pid);
        }
    }
}

pub(super) fn set_interactive_sched_class(pid: u64) {
    if pid != 0 {
        let _ = runtime::control([
            abi::SCHED_SET_CLASS,
            pid,
            abi::SCHED_CLASS_INTERACTIVE,
            0,
            0,
            0,
            0,
            0,
        ]);
    }
}

pub(super) fn start_rbus_broker(me: u64, vfs: &mut VfsStack) -> Option<RBusStack> {
    let rbus_pid = runtime::control([abi::SPAWN, abi::RBUS_BROKER, 0, 0, 0, 0, 0, 0]).ok()?[0];
    set_interactive_sched_class(rbus_pid);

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

pub(super) fn start_mcp_stack(me: u64, rbus: &mut RBusStack) -> Option<McpStack> {
    #[cfg(not(feature = "mcp-adapter"))]
    {
        let _ = (me, rbus);
        None
    }
    #[cfg(feature = "mcp-adapter")]
    {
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

        let Ok(mcp_spawned) = runtime::control([abi::SPAWN, abi::MCP_ADAPTER, 0, 0, 0, 0, 0, 0])
        else {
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
    set_interactive_sched_class(comp_pid);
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
