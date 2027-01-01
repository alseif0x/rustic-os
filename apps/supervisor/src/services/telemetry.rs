// SPDX-License-Identifier: Apache-2.0
//! Live CPU/ASLR/SMP telemetry, taskbar status updates, driver watchdog, installer runner, and stack shutdown.

use alloc::{format, string::String, vec, vec::Vec};

use crate::control::{ControlError, InstallOutcome, ServiceEndpoints};
use rustic_sdk::{
    abi::{ipc, runtime as abi, supervisor},
    ipc::Endpoint,
    rbus::{CallRequest, Value},
    runtime,
    vfs::VfsRights,
};

use super::*;

use super::desktop::notify_desktop_toast;
use super::drivers::*;

pub(super) fn driver_short_name(driver_id: u64) -> &'static str {
    match driver_id {
        abi::VIRTIO_BLK_DRV => "virtio",
        abi::NVME_DRV => "nvme",
        abi::AHCI_DRV => "ahci",
        abi::RAMDISK_DRV => "ramdisk",
        abi::VIRTIO_NET_DRV => "virtio-net-drv",
        abi::E1000E_DRV => "e1000e-drv",
        abi::RTL8169_DRV => "rtl8169-drv",
        abi::VIRTIO_SND_DRV => "virtio-snd-drv",
        abi::HDA_DRV => "hda-drv",
        abi::VIRTIO_INPUT_DRV => "virtio-input-drv",
        abi::XHCI_DRV => "xhci-drv",
        abi::I2C_HID_DRV => "i2c-hid-drv",
        abi::PS2_DRV => "ps2-drv",
        abi::VIRTIO_GPU_DRV => "virtio-gpu-drv",
        abi::DRIVER_VM_SRV => "driver-vm-srv",
        _ => "none",
    }
}

pub(super) fn parse_requested_disk_driver(plan_text: &str) -> Option<u64> {
    for line in plan_text.lines().map(str::trim) {
        if let Some(val) = line.strip_prefix("disk_driver=") {
            return match val.trim() {
                "ahci" | "ahci-drv" => Some(abi::AHCI_DRV),
                "nvme" | "nvme-drv" => Some(abi::NVME_DRV),
                "virtio" | "virtio-blk" | "virtio-blk-drv" => Some(abi::VIRTIO_BLK_DRV),
                "driver-vm" | "driver-vm-srv" | "vmd" => Some(abi::DRIVER_VM_SRV),
                _ => None,
            };
        }
    }
    None
}

pub(super) fn parse_progress_line(text: &str) -> Option<(u64, String)> {
    let last = text.lines().rev().find(|l| !l.trim().is_empty())?.trim();
    let (pct_str, msg) = last.split_once('|')?;
    let pct = pct_str.trim().parse::<u64>().ok()?.min(100);
    Some((pct, String::from(msg.trim())))
}

pub(super) fn report_sys_progress(rbus: &mut RBusStack, state: &str, percent: u64, message: &str) {
    let req = CallRequest {
        service: String::from("sys"),
        action: String::from("set_progress"),
        resource: String::from("service:sys"),
        args: vec![
            (String::from("state"), Value::Str(String::from(state))),
            (String::from("percent"), Value::U64(percent.min(100))),
            (String::from("message"), Value::Str(String::from(message))),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let _ = rbus.client.call(&req);
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_installer_process(
    me: u64,
    shell_pid: u64,
    shell_channel_token: u64,
    vfs: &mut VfsStack,
    mut rbus_progress: Option<&mut RBusStack>,
    requested_driver: Option<u64>,
    mut driver_vm: Option<&mut driver_vm::DriverVmHandle>,
    grant_console: bool,
    shell_dead: &mut bool,
) -> Result<InstallOutcome, ControlError> {
    let Ok((elf_vmo, elf_len)) = vfs.client.read_into_vmo("/bin/installer.elf") else {
        return Err(ControlError::Failed);
    };

    let candidates: [u64; 3] = match requested_driver {
        Some(abi::AHCI_DRV) => [abi::AHCI_DRV, abi::NVME_DRV, abi::VIRTIO_BLK_DRV],
        Some(abi::NVME_DRV) => [abi::NVME_DRV, abi::AHCI_DRV, abi::VIRTIO_BLK_DRV],
        _ => [abi::VIRTIO_BLK_DRV, abi::NVME_DRV, abi::AHCI_DRV],
    };

    let mut target = None;
    if requested_driver != Some(abi::DRIVER_VM_SRV) {
        for driver_id in candidates {
            if driver_id == vfs.root_driver_id {
                continue;
            }
            if let Some(req_id) = requested_driver
                && driver_id != req_id
            {
                continue;
            }
            if let Some(probed) = spawn_and_probe_block_driver(me, driver_id) {
                target = Some((driver_id, probed.0, probed.1, probed.2));
                break;
            }
        }
    }
    if target.is_none()
        && (requested_driver == Some(abi::DRIVER_VM_SRV) || requested_driver.is_none())
        && let Some((blk_pid, sup_blk_ep, sectors)) =
            driver_vm::take_driver_vm_blk(driver_vm.as_deref_mut())
    {
        target = Some((abi::DRIVER_VM_SRV, blk_pid, sup_blk_ep, sectors));
    }
    let Some((target_driver, blk_pid, sup_blk_ep, target_sectors)) = target else {
        drop(elf_vmo);
        return Err(ControlError::Failed);
    };
    let target_is_shared_driver_vm = target_driver == abi::DRIVER_VM_SRV;
    let cleanup_pre_move = |driver_vm: Option<&mut driver_vm::DriverVmHandle>| {
        if target_is_shared_driver_vm {
            if let Some(vm) = driver_vm {
                vm.blk_ep = Some(sup_blk_ep);
            } else {
                let ep = Endpoint::from_bootstrap(sup_blk_ep);
                send_driver_exit(&ep, BLK_OP_EXIT);
                let _ = ep.close();
            }
        } else {
            let ep = Endpoint::from_bootstrap(sup_blk_ep);
            send_driver_exit(&ep, BLK_OP_EXIT);
            let _ = ep.close();
            reap_with_grace(blk_pid, SHUTDOWN_GRACE_TICKS);
        }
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
        cleanup_pre_move(driver_vm);
        return Err(ControlError::Failed);
    };
    let child_pid = spawned[0];
    drop(elf_vmo);

    let Ok(vfs_pair) = runtime::control([abi::CONNECT, vfs.vfs_pid, child_pid, 0, 0, 0, 0, 0])
    else {
        kill_and_reap(child_pid);
        cleanup_pre_move(driver_vm);
        return Err(ControlError::Failed);
    };
    let (vfs_ep, child_vfs_ep) = (vfs_pair[0], vfs_pair[1]);
    // Grant READ|WRITE|CREATE so installer can read Live OS and stream progress to `/tmp/install-progress.txt`.
    if vfs
        .client
        .add_client(
            vfs_ep,
            child_pid,
            VfsRights::READ | VfsRights::WRITE | VfsRights::CREATE,
            "/",
        )
        .is_err()
    {
        let _ = runtime::control([abi::CLOSE_ENDPOINT, vfs.vfs_pid, vfs_ep, 0, 0, 0, 0, 0]);
        kill_and_reap(child_pid);
        cleanup_pre_move(driver_vm);
        return Err(ControlError::Failed);
    }

    let Ok(moved_blk) = runtime::control([
        abi::MOVE_ENDPOINT,
        me,
        sup_blk_ep,
        child_pid,
        u64::from(ipc::READ | ipc::WRITE),
        0,
        0,
        0,
    ]) else {
        kill_and_reap(child_pid);
        cleanup_pre_move(driver_vm);
        return Err(ControlError::Failed);
    };
    let child_blk_ep = moved_blk[0];

    if grant_console && runtime::control([abi::CONSOLE_GRANT, child_pid, 0, 0, 0, 0, 0, 0]).is_err()
    {
        kill_and_reap(child_pid);
        if !target_is_shared_driver_vm {
            reap_with_grace(blk_pid, VFS_SHUTDOWN_GRACE_TICKS);
        }
        return Err(ControlError::Failed);
    }
    if runtime::control([
        abi::START,
        child_pid,
        child_vfs_ep,
        child_blk_ep,
        blk_pid,
        0,
        0,
        0,
    ])
    .is_err()
    {
        if grant_console {
            let _ = runtime::control([abi::CONSOLE_GRANT, shell_pid, 0, 0, 0, 0, 0, 0]);
        }
        kill_and_reap(child_pid);
        if !target_is_shared_driver_vm {
            reap_with_grace(blk_pid, VFS_SHUTDOWN_GRACE_TICKS);
        }
        return Err(ControlError::Failed);
    }

    let mut last_pct = u64::MAX;
    let mut last_msg = String::new();
    let (exit_kind, exit_code) = loop {
        match runtime::control([abi::REAP, child_pid, 0, 0, 0, 0, 0, 0]) {
            Ok(reaped) => break (reaped[0], reaped[1]),
            Err(abi::Error::NotFound) => break (supervisor::EXIT_KILLED, 0),
            Err(_) => {
                if let Some(broker) = rbus_progress.as_deref_mut()
                    && let Ok(raw) = vfs.client.read_to_vec("/tmp/install-progress.txt")
                    && let Ok(text) = core::str::from_utf8(&raw)
                    && let Some((pct, msg)) = parse_progress_line(text)
                    && (pct != last_pct || msg != last_msg)
                {
                    last_pct = pct;
                    last_msg = msg.clone();
                    report_sys_progress(broker, "running", pct, &msg);
                }
                if matches!(
                    runtime::wait_set(&[shell_channel_token], 5),
                    Err(abi::Error::Closed)
                ) {
                    kill_and_reap(child_pid);
                    *shell_dead = true;
                    break (supervisor::EXIT_KILLED, 0);
                }
                let _ = runtime::clock();
            }
        }
    };

    if grant_console && !*shell_dead {
        let _ = runtime::control([abi::CONSOLE_GRANT, shell_pid, 0, 0, 0, 0, 0, 0]);
    }
    if !target_is_shared_driver_vm {
        reap_with_grace(blk_pid, VFS_SHUTDOWN_GRACE_TICKS);
    }
    Ok(InstallOutcome {
        exit_kind,
        exit_code,
        target_driver,
        target_sectors,
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn shutdown_rbus_mcp_and_net(
    rbus: Option<RBusStack>,
    mcp: Option<McpStack>,
    net: Option<NetStack>,
    compositor_pid: Option<u64>,
    input_drv_pids: &[u64],
    shared_usb_pid: Option<u64>,
    shared_driver_vm_pid: Option<u64>,
    gpu_drv_pid: Option<u64>,
    audio_drv_pid: Option<u64>,
    llm_drv_pid: Option<u64>,
) {
    // Drop supervisor's primary admin `RBusClient` first so `rbus-broker` closes every
    // client endpoint (signaling `mcp-adapter` to send `OP_EXIT` to `virtio-vsock-drv`),
    // sends `OP_EXIT` to `net-srv` (cascading to `virtio-net-drv` & `virtio-rng-drv`),
    // sends `UI_OP_EXIT` to `compositor` (cascading `INPUT_OP_EXIT` to all input drivers
    // and `GPU_OP_EXIT`, releasing its GOP framebuffer cleanly), sends `SND_OP_EXIT` to
    // the attached audio endpoint, sends `OP_EXIT` to the dedicated `virtio-vsock-drv`
    // LLM bridge, drops its `VfsClient` while `vfs-srv` is still live, and exits 0 cleanly.
    if let Some(RBusStack { rbus_pid, client }) = rbus {
        drop(client);
        reap_with_grace(rbus_pid, VFS_SHUTDOWN_GRACE_TICKS);
    }
    if let Some(llm_pid) = llm_drv_pid {
        reap_with_grace(llm_pid, VFS_SHUTDOWN_GRACE_TICKS);
    }
    if let Some(snd_pid) = audio_drv_pid
        && Some(snd_pid) != shared_usb_pid
        && Some(snd_pid) != shared_driver_vm_pid
    {
        reap_with_grace(snd_pid, VFS_SHUTDOWN_GRACE_TICKS);
    }
    if let Some(comp_pid) = compositor_pid {
        reap_with_grace(comp_pid, VFS_SHUTDOWN_GRACE_TICKS);
    }
    if let Some(gpu_pid) = gpu_drv_pid {
        reap_with_grace(gpu_pid, VFS_SHUTDOWN_GRACE_TICKS);
    }
    for &inp_pid in input_drv_pids {
        if Some(inp_pid) != shared_usb_pid && Some(inp_pid) != shared_driver_vm_pid {
            reap_with_grace(inp_pid, VFS_SHUTDOWN_GRACE_TICKS);
        }
    }
    if let Some(McpStack { vsock_pid, mcp_pid }) = mcp {
        reap_with_grace(mcp_pid, VFS_SHUTDOWN_GRACE_TICKS);
        reap_with_grace(vsock_pid, VFS_SHUTDOWN_GRACE_TICKS);
    }
    if let Some(NetStack {
        rng_pid,
        net_drv_pid,
        net_drv_id,
        net_drv_label: _,
        net_srv_pid,
    }) = net
    {
        reap_with_grace(net_srv_pid, VFS_SHUTDOWN_GRACE_TICKS);
        if Some(net_drv_pid) != shared_usb_pid
            && Some(net_drv_pid) != shared_driver_vm_pid
            && net_drv_id != abi::DRIVER_VM_SRV
        {
            reap_with_grace(net_drv_pid, VFS_SHUTDOWN_GRACE_TICKS);
        }
        if rng_pid != 0 {
            reap_with_grace(rng_pid, VFS_SHUTDOWN_GRACE_TICKS);
        }
    }
}

pub(super) fn shutdown_vfs_stack(vfs: Option<VfsStack>, usb_storage: Option<UsbStorageHandle>) {
    let mut usb_pid_to_reap = usb_storage.as_ref().map(|u| u.pid);
    if let Some(ref usb) = usb_storage {
        if let Some(unmounted_ep) = usb.block_ep {
            let ep = Endpoint::from_bootstrap(unmounted_ep);
            send_driver_exit(&ep, BLK_OP_EXIT);
            let _ = ep.close();
        }
        if let Some(unused_net_ep) = usb.net_ep {
            let ep = Endpoint::from_bootstrap(unused_net_ep);
            send_driver_exit(&ep, NET_OP_EXIT);
            let _ = ep.close();
        }
        if let Some(unused_audio_ep) = usb.audio_ep {
            let ep = Endpoint::from_bootstrap(unused_audio_ep);
            send_driver_exit(&ep, SND_OP_EXIT);
            let _ = ep.close();
        }
    }
    if let Some(VfsStack {
        blk_pid,
        root_driver_id: _,
        fat_blk_pid,
        usb_blk_pid,
        vfs_pid,
        client,
    }) = vfs
    {
        if usb_pid_to_reap.is_none() {
            usb_pid_to_reap = usb_blk_pid;
        }
        // Dropping the primary bootstrap VFS client closes its endpoint, triggering `vfs-srv`
        // to sync all mounts (`/`, `/mnt/fat`, `/mnt/usb`), send `OP_EXIT` to all attached
        // block drivers, and exit cleanly.
        drop(client);
        reap_with_grace(vfs_pid, VFS_SHUTDOWN_GRACE_TICKS);
        if let Some(UsbStorageHandle {
            ctrl_ep: Some(ep), ..
        }) = usb_storage
        {
            send_driver_exit(&ep, INPUT_OP_EXIT);
            let _ = ep.close();
        }
        if let Some(usb_pid) = usb_pid_to_reap {
            reap_with_grace(usb_pid, VFS_SHUTDOWN_GRACE_TICKS);
        }
        if let Some(fat_pid) = fat_blk_pid {
            reap_with_grace(fat_pid, VFS_SHUTDOWN_GRACE_TICKS);
        }
        reap_with_grace(blk_pid, VFS_SHUTDOWN_GRACE_TICKS);
    } else if let Some(usb) = usb_storage {
        if let Some(ep) = usb.ctrl_ep {
            send_driver_exit(&ep, INPUT_OP_EXIT);
            let _ = ep.close();
        }
        reap_with_grace(usb.pid, VFS_SHUTDOWN_GRACE_TICKS);
    }
}

pub(super) fn reap_dead_input_drivers(
    input_drv_pids: &mut Vec<u64>,
    usb_storage: &Option<UsbStorageHandle>,
    driver_vm: &Option<driver_vm::DriverVmHandle>,
) {
    let shared_usb_pid = usb_storage.as_ref().map(|u| u.pid);
    let shared_driver_vm_pid = driver_vm.as_ref().map(|vm| vm.pid);
    input_drv_pids.retain(|&pid| {
        Some(pid) == shared_usb_pid || Some(pid) == shared_driver_vm_pid || !try_reap(pid)
    });
}

#[allow(clippy::too_many_arguments)]
pub(super) fn poll_driver_watchdog(
    me: u64,
    vfs: Option<&mut VfsStack>,
    rbus: Option<&mut RBusStack>,
    net: &mut Option<NetStack>,
    usb_storage: &mut Option<UsbStorageHandle>,
    driver_vm: &mut Option<driver_vm::DriverVmHandle>,
    audio_drv_pid: &mut Option<u64>,
    audio_drv_id: &mut Option<u64>,
    services: &mut ServiceEndpoints,
    jobs: &[TrackedJob],
    desktop_session: &mut DesktopSessionState,
    notify_desktop: bool,
) {
    let Some(rbus_stack) = rbus else {
        return;
    };

    // 1. Audio driver watchdog (`virtio-snd-drv` / `hda-drv` / USB `UAC 1.0`).
    if let Some(old_pid) = *audio_drv_pid
        && *audio_drv_id != Some(abi::XHCI_DRV)
        && *audio_drv_id != Some(abi::DRIVER_VM_SRV)
        && try_reap(old_pid)
    {
        let prev_name = audio_drv_id.map_or("audio-drv", driver_short_name);
        *audio_drv_pid = None;
        if let Some((new_pid, new_id)) = start_audio_driver(me, rbus_stack, usb_storage, driver_vm)
        {
            *audio_drv_pid = Some(new_pid);
            *audio_drv_id = Some(new_id);
            let new_name = driver_short_name(new_id);
            desktop_session.driver_recoveries = desktop_session.driver_recoveries.saturating_add(1);
            desktop_session.last_recovery = format!("{new_name} PID {old_pid}->{new_pid}");
            publish_live_telemetry(rbus_stack, jobs, desktop_session, true);
            if notify_desktop {
                notify_desktop_toast(
                    rbus_stack,
                    "Driver Recovered",
                    &format!("{new_name} PID {old_pid}->{new_pid} recovered"),
                );
            }
        } else {
            desktop_session.last_recovery = format!("{prev_name} offline");
            publish_live_telemetry(rbus_stack, jobs, desktop_session, true);
        }
    }

    // 2. Network stack watchdog (`virtio-net-drv` / `e1000e-drv` / `rtl8169-drv` + `net-srv`).
    let net_faulted = if let Some(ns) = net.as_ref() {
        let nic_dead = ns.net_drv_id != abi::XHCI_DRV
            && ns.net_drv_id != abi::DRIVER_VM_SRV
            && try_reap(ns.net_drv_pid);
        let srv_dead = try_reap(ns.net_srv_pid);
        let rng_dead = ns.rng_pid != 0 && try_reap(ns.rng_pid);
        if nic_dead || srv_dead || rng_dead {
            Some((ns.net_drv_pid, ns.net_drv_id, ns.net_srv_pid, ns.rng_pid))
        } else {
            None
        }
    } else {
        None
    };

    if let Some((old_nic_pid, old_drv_id, old_srv_pid, old_rng_pid)) = net_faulted {
        *net = None;
        services.net_srv_pid = 0;
        kill_and_reap(old_srv_pid);
        if old_drv_id != abi::XHCI_DRV && old_drv_id != abi::DRIVER_VM_SRV {
            kill_and_reap(old_nic_pid);
        }
        if old_rng_pid != 0 {
            kill_and_reap(old_rng_pid);
        }

        if let Some(new_stack) = start_net_stack(me, rbus_stack, usb_storage, driver_vm) {
            let new_drv_pid = new_stack.net_drv_pid;
            let new_name = driver_short_name(new_stack.net_drv_id);
            desktop_session.nic_driver_label = new_stack.net_drv_label;
            desktop_session.net_poll.invalidate();
            services.net_srv_pid = new_stack.net_srv_pid;
            *net = Some(new_stack);
            if let Some(vfs_stack) = vfs {
                restore_persisted_system_settings(vfs_stack, rbus_stack);
            }
            desktop_session.driver_recoveries = desktop_session.driver_recoveries.saturating_add(1);
            desktop_session.last_recovery = format!("{new_name} PID {old_nic_pid}->{new_drv_pid}");
            publish_power_telemetry(rbus_stack, desktop_session, true);
            publish_live_telemetry(rbus_stack, jobs, desktop_session, true);
            if notify_desktop {
                notify_desktop_toast(
                    rbus_stack,
                    "Driver Recovered",
                    &format!("{new_name} PID {old_nic_pid}->{new_drv_pid} recovered"),
                );
            }
        }
    }
}

pub(super) fn builtin_program_name(prog: u64) -> &'static str {
    match prog {
        abi::SUPERVISOR => "supervisor",
        abi::SHELL => "shell",
        abi::VIRTIO_BLK_DRV => "virtio-blk-drv",
        abi::VFS_SRV => "vfs-srv",
        abi::VIRTIO_VSOCK_DRV => "virtio-vsock-drv",
        abi::RBUS_BROKER => "rbus-broker",
        abi::MCP_ADAPTER => "mcp-adapter",
        abi::VIRTIO_RNG_DRV => "virtio-rng-drv",
        abi::VIRTIO_NET_DRV => "virtio-net-drv",
        abi::NET_SRV => "net-srv",
        abi::NVME_DRV => "nvme-drv",
        abi::COMPOSITOR => "compositor",
        abi::VIRTIO_INPUT_DRV => "virtio-input-drv",
        abi::AHCI_DRV => "ahci-drv",
        abi::E1000E_DRV => "e1000e-drv",
        abi::XHCI_DRV => "xhci-drv",
        abi::VIRTIO_GPU_DRV => "virtio-gpu-drv",
        abi::VIRTIO_SND_DRV => "virtio-snd-drv",
        abi::RTL8169_DRV => "rtl8169-drv",
        abi::HDA_DRV => "hda-drv",
        abi::RAMDISK_DRV => "ramdisk-drv",
        abi::PS2_DRV => "ps2-drv",
        abi::I2C_HID_DRV => "i2c-hid-drv",
        abi::DRIVER_VM_SRV => "driver-vm-srv",
        _ => "user-elf",
    }
}

pub(super) fn publish_live_telemetry(
    rbus: &mut RBusStack,
    jobs: &[TrackedJob],
    desktop_session: &mut DesktopSessionState,
    force: bool,
) {
    let now = runtime::clock();
    if !force
        && desktop_session.last_telemetry_tick != 0
        && now.saturating_sub(desktop_session.last_telemetry_tick) < 150
    {
        return;
    }
    desktop_session.last_telemetry_tick = now;
    let Ok(info) = runtime::control([abi::INFO, 0, 0, 0, 0, 0, 0, 0]) else {
        return;
    };
    let free_frames = info[2];
    let capacity = info[3].min(64);
    let ipc_channels = info[5];
    let heap_pages = info[7];
    if desktop_session.baseline_total_frames < free_frames {
        desktop_session.baseline_total_frames = free_frames;
    }
    // Keep a realistic baseline frame estimate so RAM used percentage is meaningful.
    let total_frames = desktop_session
        .baseline_total_frames
        .max(free_frames.saturating_add(heap_pages).saturating_add(4096));

    let (cpu_cores, cpu_busy) = match runtime::control([abi::IPC_INFO, 0, 0, 0, 0, 0, 0, 0]) {
        Ok(ipc_info) => (ipc_info[6].max(1), ipc_info[7]),
        Err(_) => (
            desktop_session.cpu_cores.max(1),
            desktop_session.prev_cpu_busy,
        ),
    };
    desktop_session.cpu_cores = cpu_cores;

    let mut cur_core_busy = desktop_session.prev_core_busy;
    if let Ok(cpu_info) = runtime::control([abi::CPU_INFO, 0, 0, 0, 0, 0, 0, 0]) {
        let src_code = cpu_info[1] & 0xFF;
        desktop_session.aslr_source = if src_code == 2 {
            "RDRAND+TSC"
        } else {
            "TSC+SplitMix64"
        };
        desktop_session.smp_migrations = cpu_info[1] >> 8;
        for (idx, slot) in cur_core_busy.iter_mut().enumerate() {
            *slot = cpu_info[2 + idx];
        }
    } else if desktop_session.aslr_source.is_empty() {
        desktop_session.aslr_source = "TSC+SplitMix64";
    }

    let mut raw_entries: Vec<(u64, u64, u64, u64, u64, u64)> = Vec::new();
    for slot in 0..capacity {
        let Ok(entry) = runtime::control([abi::PROCESS, slot, 0, 0, 0, 0, 0, 0]) else {
            continue;
        };
        let pid = entry[0];
        let state = entry[1];
        if pid == 0 || state == 0 {
            continue;
        }
        let (load_bias, stack_top, heap_base) =
            match runtime::control([abi::PROC_MEM, slot, 0, 0, 0, 0, 0, 0]) {
                Ok(mem) if mem[0] == pid => (mem[1], mem[2], mem[3]),
                _ => (0, 0, 0),
            };
        raw_entries.push((pid, entry[6], entry[7], stack_top, heap_base, load_bias));
    }

    let dt = now.saturating_sub(desktop_session.prev_cpu_wall_tick);
    if desktop_session.prev_cpu_wall_tick == 0 || dt >= 10 {
        let denom = dt.max(1).saturating_mul(cpu_cores);
        let d_busy = cpu_busy.saturating_sub(desktop_session.prev_cpu_busy);
        let mut proc_sum_pct = 0u64;
        let mut next_prev = alloc::collections::BTreeMap::new();
        let mut next_pcts = alloc::collections::BTreeMap::new();
        for &(pid, _, cpu_ticks, _, _, _) in &raw_entries {
            let prev = desktop_session
                .prev_proc_ticks
                .get(&pid)
                .copied()
                .unwrap_or(0);
            let d_proc = cpu_ticks.saturating_sub(prev);
            let pct = if desktop_session.prev_cpu_wall_tick == 0 {
                d_proc
                    .saturating_mul(100)
                    .checked_div(now.max(1).saturating_mul(cpu_cores))
                    .unwrap_or(0)
                    .min(100)
            } else {
                d_proc
                    .saturating_mul(100)
                    .checked_div(denom)
                    .unwrap_or(0)
                    .min(100)
            };
            proc_sum_pct = proc_sum_pct.saturating_add(pct);
            next_prev.insert(pid, cpu_ticks);
            next_pcts.insert(pid, pct);
        }
        let core_denom = if desktop_session.prev_cpu_wall_tick == 0 {
            now.max(1)
        } else {
            dt.max(1)
        };
        let core_count = cpu_cores.min(6) as usize;
        for (idx, &cur_busy) in cur_core_busy.iter().enumerate().take(core_count) {
            let d_core = cur_busy.saturating_sub(desktop_session.prev_core_busy[idx]);
            desktop_session.cpu_core_pcts[idx] = d_core
                .saturating_mul(100)
                .checked_div(core_denom)
                .unwrap_or(0)
                .min(100);
        }
        let total_from_busy = if desktop_session.prev_cpu_wall_tick == 0 {
            cpu_busy
                .saturating_mul(100)
                .checked_div(now.max(1).saturating_mul(cpu_cores))
                .unwrap_or(0)
                .min(100)
        } else {
            d_busy
                .saturating_mul(100)
                .checked_div(denom)
                .unwrap_or(0)
                .min(100)
        };
        desktop_session.cpu_usage_pct = total_from_busy.max(proc_sum_pct.min(100));
        desktop_session.prev_cpu_wall_tick = now;
        desktop_session.prev_cpu_busy = cpu_busy;
        desktop_session.prev_core_busy = cur_core_busy;
        desktop_session.prev_proc_ticks = next_prev;
        desktop_session.last_proc_cpu_pct = next_pcts;
    }

    let mut core_csv = String::new();
    for idx in 0..(cpu_cores.min(6) as usize) {
        if idx > 0 {
            core_csv.push(',');
        }
        core_csv.push_str(&format!("{}", desktop_session.cpu_core_pcts[idx]));
    }

    let mut user_rows = String::new();
    let mut sys_rows = String::new();
    for (pid, prog, _, stack_top, heap_base, load_bias) in raw_entries {
        let cpu_pct = desktop_session
            .last_proc_cpu_pct
            .get(&pid)
            .copied()
            .unwrap_or(0);
        if let Some(job) = jobs.iter().find(|j| j.pid == pid) {
            let killable = !matches!(job.name.as_str(), "login-gui" | "sysmon");
            let role = if killable { "User App" } else { "Desktop" };
            user_rows.push_str(&format!(
                "{pid}|{}|{role}|{}|{cpu_pct}|{stack_top:x}|{heap_base:x}|{load_bias:x}\n",
                job.name,
                u8::from(killable)
            ));
        } else {
            let pname = builtin_program_name(prog);
            sys_rows.push_str(&format!(
                "{pid}|{pname}|System|0|{cpu_pct}|{stack_top:x}|{heap_base:x}|{load_bias:x}\n"
            ));
        }
    }
    let mut procs = user_rows;
    procs.push_str(&sys_rows);

    let _ = rbus.client.call(&CallRequest {
        service: String::from("sys"),
        action: String::from("set_telemetry"),
        resource: String::from("service:sys"),
        args: vec![
            (String::from("free_frames"), Value::U64(free_frames)),
            (String::from("total_frames"), Value::U64(total_frames)),
            (String::from("heap_pages"), Value::U64(heap_pages)),
            (String::from("ipc_channels"), Value::U64(ipc_channels)),
            (String::from("procs"), Value::Str(procs)),
            (
                String::from("driver_recoveries"),
                Value::U64(desktop_session.driver_recoveries),
            ),
            (
                String::from("last_recovery"),
                Value::Str(desktop_session.last_recovery.clone()),
            ),
            (
                String::from("cpu_usage_pct"),
                Value::U64(desktop_session.cpu_usage_pct),
            ),
            (String::from("cpu_cores"), Value::U64(cpu_cores)),
            (String::from("cpu_core_pcts"), Value::Str(core_csv)),
            (
                String::from("aslr_source"),
                Value::Str(String::from(if desktop_session.aslr_source.is_empty() {
                    "TSC+SplitMix64"
                } else {
                    desktop_session.aslr_source
                })),
            ),
            (
                String::from("smp_migrations"),
                Value::U64(desktop_session.smp_migrations),
            ),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    });
    let used_frames = total_frames.saturating_sub(free_frames);
    let ram_pct = used_frames
        .saturating_mul(100)
        .checked_div(total_frames.max(1))
        .unwrap_or(0)
        .min(100);
    publish_ui_shell_telemetry(rbus, jobs, desktop_session, ram_pct, force);
    publish_kernel_diag(rbus, force);
}

fn count_pending_approvals(rbus: &mut RBusStack) -> u64 {
    let Ok(resp) = rbus.client.call(&CallRequest {
        service: String::from("approval"),
        action: String::from("list"),
        resource: String::from("service:approval"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }) else {
        return 0;
    };
    if resp.status.is_err() {
        return 0;
    }
    let Some(Value::List(entries)) = resp.payload.get("entries") else {
        return 0;
    };
    let count = entries
        .iter()
        .filter(|e| e.get("state").and_then(Value::as_str) == Some("pending"))
        .count();
    (count as u64).min(255)
}

fn query_shell_net_telemetry(
    rbus: &mut RBusStack,
    desktop_session: &DesktopSessionState,
) -> (watchdog::NetTelemetrySnapshot, bool) {
    let mut wifi_connected = false;
    let mut wifi_rssi: i8 = 0;
    let mut wifi_ssid = String::new();
    let mut bt_enabled = false;
    let mut wifi_active_nic = false;
    let mut any_ok = false;

    // Query cached status ONLY — never trigger live Wi-Fi or Bluetooth scans.
    if let Ok(resp) = rbus.client.call(&CallRequest {
        service: String::from("net"),
        action: String::from("wifi_status"),
        resource: String::from("service:net"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }) && resp.status.is_ok()
    {
        any_ok = true;
        wifi_connected = resp
            .payload
            .get("connected")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if wifi_connected
            && let Some(ssid) = resp.payload.get("ssid").and_then(Value::as_str)
            && !ssid.trim().is_empty()
        {
            wifi_ssid = String::from(ssid.trim());
        }
        if let Some(raw_rssi) = resp.payload.get("rssi_dbm").and_then(Value::as_str)
            && let Ok(parsed) = raw_rssi.trim().parse::<i64>()
        {
            wifi_rssi = parsed.clamp(-127, 0) as i8;
        }
        bt_enabled = resp
            .payload
            .get("bt_enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let vm_running = resp
            .payload
            .get("vm_running")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let net_kind = resp
            .payload
            .get("net_kind")
            .and_then(Value::as_str)
            .unwrap_or("");
        wifi_active_nic = vm_running || net_kind == "wifi";
    }

    if !bt_enabled
        && let Ok(resp) = rbus.client.call(&CallRequest {
            service: String::from("net"),
            action: String::from("bt_status"),
            resource: String::from("service:net"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        })
        && resp.status.is_ok()
    {
        any_ok = true;
        bt_enabled = resp
            .payload
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    }

    let has_nic =
        !desktop_session.nic_driver_label.is_empty() && desktop_session.nic_driver_label != "none";
    let mut net_online = false;
    if let Ok(resp) = rbus.client.call(&CallRequest {
        service: String::from("net"),
        action: String::from("info"),
        resource: String::from("service:net"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }) && resp.status.is_ok()
    {
        any_ok = true;
        let profile = resp
            .payload
            .get("profile")
            .and_then(Value::as_str)
            .unwrap_or("offline");
        let dhcp = resp
            .payload
            .get("dhcp")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let ip = resp
            .payload
            .get("ip")
            .and_then(Value::as_str)
            .unwrap_or("0.0.0.0");
        let has_ip = dhcp || (!ip.is_empty() && ip != "0.0.0.0" && ip != "10.0.2.15");
        let link_up = if wifi_active_nic {
            wifi_connected
        } else {
            has_nic
        };
        net_online = link_up && has_ip && profile != "offline";
    }

    (
        watchdog::NetTelemetrySnapshot {
            net_online,
            bt_enabled,
            wifi_connected,
            wifi_rssi,
            wifi_ssid,
        },
        any_ok,
    )
}

fn publish_ui_shell_telemetry(
    rbus: &mut RBusStack,
    jobs: &[TrackedJob],
    desktop_session: &mut DesktopSessionState,
    ram_pct: u64,
    force: bool,
) {
    let ssh_active = jobs.iter().any(|j| j.name == "sshd");
    let power_profile = if desktop_session.power_profile.is_empty() {
        "balanced"
    } else {
        desktop_session.power_profile
    };
    let pending_approvals = count_pending_approvals(rbus);
    let now = runtime::clock();
    let net_snap = if desktop_session.net_poll.should_query(now, force) {
        let (snap, ok) = query_shell_net_telemetry(rbus, desktop_session);
        if ok {
            desktop_session.net_poll.record_success(now, snap.clone());
            snap
        } else {
            desktop_session.net_poll.record_failure(now);
            desktop_session.net_poll.cached()
        }
    } else {
        desktop_session.net_poll.cached()
    };
    let brightness_pct = if desktop_session.backlight_pct == 0 {
        super::desktop_actions::MAX_BRIGHTNESS_PCT
    } else {
        u64::from(desktop_session.backlight_pct).clamp(
            super::desktop_actions::MIN_BRIGHTNESS_PCT,
            super::desktop_actions::MAX_BRIGHTNESS_PCT,
        )
    };
    let wifi_ssid = if net_snap.wifi_connected {
        net_snap.wifi_ssid
    } else {
        String::new()
    };
    let _ = rbus.client.call(&CallRequest {
        service: String::from("ui"),
        action: String::from("set_telemetry"),
        resource: String::from("service:ui"),
        args: vec![
            (
                String::from("cpu"),
                Value::U64(desktop_session.cpu_usage_pct.min(100)),
            ),
            (String::from("ram"), Value::U64(ram_pct.min(100))),
            (
                String::from("pending_approvals"),
                Value::U64(pending_approvals),
            ),
            (String::from("fps"), Value::U64(60)),
            (
                String::from("power_profile"),
                Value::Str(String::from(power_profile)),
            ),
            (String::from("ssh_active"), Value::Bool(ssh_active)),
            (String::from("cow_healthy"), Value::Bool(true)),
            (String::from("net_online"), Value::Bool(net_snap.net_online)),
            (String::from("bt_enabled"), Value::Bool(net_snap.bt_enabled)),
            (
                String::from("wifi_connected"),
                Value::Bool(net_snap.wifi_connected),
            ),
            (
                String::from("wifi_rssi"),
                Value::Str(format!("{}", net_snap.wifi_rssi)),
            ),
            (String::from("wifi_ssid"), Value::Str(wifi_ssid)),
            (String::from("brightness_pct"), Value::U64(brightness_pct)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    });
}

pub(super) fn publish_power_telemetry(
    rbus: &mut RBusStack,
    desktop_session: &mut DesktopSessionState,
    force: bool,
) {
    let now = runtime::clock();
    if !force
        && desktop_session.last_power_tick != 0
        && now.saturating_sub(desktop_session.last_power_tick)
            < watchdog::POWER_TELEMETRY_IDLE_TICKS
    {
        return;
    }
    desktop_session.last_power_tick = now;

    let Ok(words) = runtime::control([abi::POWER_INFO, 0, 0, 0, 0, 0, 0, 0]) else {
        return;
    };
    let flags = words[0];
    let ac_online = (flags & (1 << 0)) != 0;
    let battery_present = (flags & (1 << 1)) != 0;
    let has_s5 = (flags & (1 << 2)) != 0;
    let has_reset = (flags & (1 << 3)) != 0;
    let has_ec = (flags & (1 << 4)) != 0;
    let temp_hw_dts = (flags & (1 << 5)) != 0;
    let fadt_present = (flags & (1 << 6)) != 0;
    let charging = (flags & (1 << 7)) != 0;
    let discharging = (flags & (1 << 8)) != 0;
    let ec_live = (flags & (1 << 9)) != 0;
    let has_backlight = (flags & (1 << 10)) != 0;
    let has_s3 = (flags & (1 << 11)) != 0;
    let hwp_supported = (flags & (1 << 12)) != 0;
    let aml_parsed = (flags & (1 << 13)) != 0;
    let power_mode = match (flags >> 16) & 0x3 {
        1 => "powersave",
        2 => "performance",
        _ => "balanced",
    };
    let battery_pct = words[1].min(100);
    let temp_deci_c = words[2].min(2000);
    let backlight_pct = words[7].min(100);
    let pm_profile = match words[3] {
        1 => "Desktop",
        2 => "Mobile",
        3 => "Workstation",
        4 => "EnterpriseServer",
        5 => "SOHOServer",
        6 => "AppliancePC",
        7 => "PerformanceServer",
        8 => "Tablet",
        _ => "Unspecified",
    };
    let ac_adapters = words[4] & 0xFF;
    let batteries = (words[4] >> 8) & 0xFF;
    let thermal_zones = (words[4] >> 16) & 0xFF;
    let aml_objects = (words[4] >> 32) & 0xFFFF;
    let pm1a_port = words[5] & 0xFFFF;
    let s3_slp_typa = (words[5] >> 48) & 0xFF;
    let temp_source = if temp_hw_dts {
        "cpu-dts"
    } else {
        "acpi-nominal"
    };

    desktop_session.ac_online = ac_online;
    desktop_session.battery_present = battery_present;
    desktop_session.battery_pct = battery_pct as u8;
    desktop_session.backlight_pct =
        super::desktop_actions::clamp_telemetry_brightness(has_backlight, backlight_pct) as u8;
    desktop_session.temp_deci_c = temp_deci_c as u16;
    desktop_session.power_profile = power_mode;

    let nic = if desktop_session.nic_driver_label.is_empty() {
        "none"
    } else {
        desktop_session.nic_driver_label
    };
    let _ = rbus.client.call(&CallRequest {
        service: String::from("sys"),
        action: String::from("set_power_info"),
        resource: String::from("service:sys"),
        args: vec![
            (String::from("fadt_present"), Value::Bool(fadt_present)),
            (String::from("ac_online"), Value::Bool(ac_online)),
            (
                String::from("battery_present"),
                Value::Bool(battery_present),
            ),
            (String::from("battery_pct"), Value::U64(battery_pct)),
            (String::from("charging"), Value::Bool(charging)),
            (String::from("discharging"), Value::Bool(discharging)),
            (String::from("ec_live"), Value::Bool(ec_live)),
            (String::from("has_backlight"), Value::Bool(has_backlight)),
            (String::from("backlight_pct"), Value::U64(backlight_pct)),
            (String::from("temp_deci_c"), Value::U64(temp_deci_c)),
            (
                String::from("temp_source"),
                Value::Str(String::from(temp_source)),
            ),
            (
                String::from("pm_profile"),
                Value::Str(String::from(pm_profile)),
            ),
            (String::from("has_s5"), Value::Bool(has_s5)),
            (String::from("has_s3"), Value::Bool(has_s3)),
            (String::from("s3_slp_typa"), Value::U64(s3_slp_typa)),
            (String::from("hwp_supported"), Value::Bool(hwp_supported)),
            (String::from("aml_parsed"), Value::Bool(aml_parsed)),
            (String::from("aml_objects"), Value::U64(aml_objects)),
            (
                String::from("power_mode"),
                Value::Str(String::from(power_mode)),
            ),
            (String::from("has_reset"), Value::Bool(has_reset)),
            (String::from("has_ec"), Value::Bool(has_ec)),
            (String::from("pm1a_port"), Value::U64(pm1a_port)),
            (String::from("ac_adapters"), Value::U64(ac_adapters)),
            (String::from("batteries"), Value::U64(batteries)),
            (String::from("thermal_zones"), Value::U64(thermal_zones)),
            (String::from("nic_driver"), Value::Str(String::from(nic))),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    });
    if force {
        publish_tpm_telemetry(rbus);
    } else if desktop_session.last_telemetry_tick == 0 {
        publish_kernel_diag(rbus, false);
    }
}

fn bar0_kind_str(kind: u8) -> &'static str {
    match kind {
        rustic_sdk::hw::BAR_MEM32 => "mem32",
        rustic_sdk::hw::BAR_MEM64 => "mem64",
        rustic_sdk::hw::BAR_IO => "io",
        _ => "none",
    }
}

fn format_bar_size(size: u64) -> String {
    if size == 0 {
        String::from("0")
    } else if size >= 1024 * 1024 && size.is_multiple_of(1024 * 1024) {
        format!("{}M", size / (1024 * 1024))
    } else if size >= 1024 && size.is_multiple_of(1024) {
        format!("{}K", size / 1024)
    } else {
        format!("{size}B")
    }
}

fn format_pci_list(entries: &[rustic_sdk::hw::PciListEntry]) -> String {
    const MAX_PCI_TEXT_BYTES: usize = 8 * 1024;
    let mut out = String::new();
    for e in entries {
        let class_name = rustic_sdk::hw::pci_class_name(e.class, e.subclass);
        let bar_kind = bar0_kind_str(e.bar0_kind);
        let bar_size = format_bar_size(e.bar0_size);
        let claim = if e.claimed != 0 { "claimed" } else { "free" };
        let line = format!(
            "{:02x}:{:02x}.{} {:04x}:{:04x} class={:02x}:{:02x}:{:02x} [{}] bar0={}@{:#x}({}) {}\n",
            e.bus,
            e.device,
            e.function,
            e.vendor_id,
            e.device_id,
            e.class,
            e.subclass,
            e.prog_if,
            class_name,
            bar_kind,
            e.bar0_addr,
            bar_size,
            claim,
        );
        if out.len().saturating_add(line.len()) > MAX_PCI_TEXT_BYTES {
            break;
        }
        out.push_str(&line);
    }
    out
}

pub(super) fn publish_kernel_diag(rbus: &mut RBusStack, include_pci: bool) {
    let mut args = Vec::new();
    if let Ok(raw) = rustic_sdk::hw::read_klog(14_336) {
        let text = String::from_utf8_lossy(&raw).into_owned();
        args.push((String::from("dmesg"), Value::Str(text)));
    }
    if include_pci && let Ok(entries) = rustic_sdk::hw::list_pci_devices() {
        let count = entries.len() as u64;
        let pci_text = format_pci_list(&entries);
        args.push((String::from("pci_text"), Value::Str(pci_text)));
        args.push((String::from("pci_count"), Value::U64(count)));
    }
    if args.is_empty() {
        return;
    }
    let _ = rbus.client.call(&CallRequest {
        service: String::from("sys"),
        action: String::from("set_diag"),
        resource: String::from("service:sys"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    });
}

fn publish_tpm_telemetry(rbus: &mut RBusStack) {
    let Ok(words) = runtime::control([abi::TPM_INFO, 0, 0, 0, 0, 0, 0, 0]) else {
        return;
    };
    let flags = words[0];
    let acpi_present = (flags & (1 << 0)) != 0;
    let hw_present = (flags & (1 << 1)) != 0;
    let is_crb = (flags & (1 << 2)) != 0;
    let is_tis = (flags & (1 << 3)) != 0;
    let startup_ok = (flags & (1 << 4)) != 0;
    let pcr0_hw = (flags & (1 << 5)) != 0;
    let rng_ok = (flags & (1 << 6)) != 0;
    let start_method = words[1] & 0xFFFF;
    let vendor_id = (words[1] >> 16) & 0xFFFF;
    let device_id = (words[1] >> 32) & 0xFFFF;
    let control_area_addr = words[2];
    let interface = if is_crb {
        "crb"
    } else if is_tis {
        "tis"
    } else {
        "none"
    };
    let mut pcr0_hex = String::with_capacity(64);
    for word in &words[3..7] {
        for byte in word.to_le_bytes() {
            let _ = core::fmt::Write::write_fmt(&mut pcr0_hex, format_args!("{byte:02x}"));
        }
    }
    let _ = rbus.client.call(&CallRequest {
        service: String::from("sys"),
        action: String::from("set_tpm_info"),
        resource: String::from("service:sys"),
        args: vec![
            (String::from("acpi_present"), Value::Bool(acpi_present)),
            (String::from("hw_present"), Value::Bool(hw_present)),
            (
                String::from("interface"),
                Value::Str(String::from(interface)),
            ),
            (String::from("start_method"), Value::U64(start_method)),
            (String::from("vendor_id"), Value::U64(vendor_id)),
            (String::from("device_id"), Value::U64(device_id)),
            (
                String::from("control_area_addr"),
                Value::U64(control_area_addr),
            ),
            (String::from("startup_ok"), Value::Bool(startup_ok)),
            (String::from("pcr0_hw"), Value::Bool(pcr0_hw)),
            (String::from("rng_ok"), Value::Bool(rng_ok)),
            (String::from("pcr0_hex"), Value::Str(pcr0_hex)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    });
}

pub(super) fn update_taskbar_status(
    rbus: &mut RBusStack,
    desktop_session: &mut DesktopSessionState,
    force: bool,
) {
    let now = runtime::clock();
    if !force && now.saturating_sub(desktop_session.last_status_tick) < 150 {
        return;
    }
    desktop_session.last_status_tick = now;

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
        return;
    };
    if resp.status.is_err() {
        return;
    }
    let user = resp
        .payload
        .get("user")
        .and_then(Value::as_str)
        .unwrap_or("user");
    let locked = resp
        .payload
        .get("locked")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let vault_unlocked = resp
        .payload
        .get("vault_unlocked")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let keymap = resp
        .payload
        .get("keymap")
        .and_then(Value::as_str)
        .unwrap_or("us");
    let volume = resp
        .payload
        .get("volume")
        .and_then(Value::as_u64)
        .unwrap_or(80);
    let usb_mounted = resp
        .payload
        .get("usb_mounted")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let tz_offset_min = resp
        .payload
        .get("tz_offset_min")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0)
        .clamp(-720, 840);
    let ntp_offset_secs = resp
        .payload
        .get("ntp_offset_secs")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);

    let wall_ns = runtime::time_wall_ns();
    let (clock_hhmm, cal_ymd) = if wall_ns > 0 {
        let base_secs = wall_ns / rustic_sdk::time::NANOS_PER_SEC;
        let synced_secs = if ntp_offset_secs >= 0 {
            base_secs.saturating_add(ntp_offset_secs as u64)
        } else {
            base_secs.saturating_sub(ntp_offset_secs.unsigned_abs())
        };
        let local_secs = if tz_offset_min >= 0 {
            synced_secs.saturating_add((tz_offset_min as u64) * 60)
        } else {
            synced_secs.saturating_sub(tz_offset_min.unsigned_abs() * 60)
        };
        let dt = rustic_sdk::time::unix_secs_to_utc(local_secs);
        (
            format!("{:02}:{:02}", dt.hour, dt.minute),
            Some((u64::from(dt.year), u64::from(dt.month), u64::from(dt.day))),
        )
    } else {
        (String::from("--:--"), None)
    };

    let km_tag = if keymap == "es" { "ES" } else { "US" };
    let vol_tag = if volume == 0 {
        String::from("MUTE")
    } else {
        format!("V{volume}")
    };
    let usb_tag = if usb_mounted { "USB | " } else { "" };
    let state_tag = if locked {
        "LOCKED"
    } else if vault_unlocked {
        "V:OK"
    } else {
        "V:LCK"
    };
    let status = format!("{user} | {km_tag} | {vol_tag} | {usb_tag}{state_tag} | {clock_hhmm}");
    let status_key = format!(
        "{status}|{}|{}|{}|{}",
        u8::from(desktop_session.ac_online),
        u8::from(desktop_session.battery_present),
        desktop_session.battery_pct,
        desktop_session.temp_deci_c,
    );
    if !force && status_key == desktop_session.last_status_text {
        return;
    }

    let mut status_args = vec![
        (String::from("text"), Value::Str(status)),
        (String::from("volume"), Value::U64(volume.min(100))),
        (
            String::from("ac_online"),
            Value::Bool(desktop_session.ac_online),
        ),
        (
            String::from("battery_present"),
            Value::Bool(desktop_session.battery_present),
        ),
        (
            String::from("battery_pct"),
            Value::U64(u64::from(desktop_session.battery_pct)),
        ),
        (
            String::from("temp_deci_c"),
            Value::U64(u64::from(desktop_session.temp_deci_c)),
        ),
    ];
    if let Some((y, m, d)) = cal_ymd {
        status_args.push((String::from("year"), Value::U64(y)));
        status_args.push((String::from("month"), Value::U64(m)));
        status_args.push((String::from("day"), Value::U64(d)));
    }
    let set_req = CallRequest {
        service: String::from("ui"),
        action: String::from("status_bar"),
        resource: String::from("service:ui"),
        args: status_args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    if rbus.client.call(&set_req).is_ok() {
        desktop_session.last_status_text = status_key;
    }
}
