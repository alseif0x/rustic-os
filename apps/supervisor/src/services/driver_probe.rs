// SPDX-License-Identifier: Apache-2.0
//! Ring-3 hardware driver IPC probing, spawn-and-probe bring-up helpers,
//! probe teardown, and live hardware inventory publication.

#![forbid(unsafe_code)]

use alloc::{format, string::String, vec, vec::Vec};

use rustic_sdk::{
    abi::{block as block_abi, ipc, runtime as abi},
    ipc::{Endpoint, Message},
    rbus::{CallRequest, Value},
    runtime,
};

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

pub(super) fn probe_optional_rng(me: u64) -> (u64, Option<u64>) {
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

pub(super) fn cleanup_optional_rng(rng_pid: u64, sup_rng_ep: Option<u64>) {
    if let Some(ep_h) = sup_rng_ep {
        let ep = Endpoint::from_bootstrap(ep_h);
        send_driver_exit(&ep, RNG_OP_EXIT);
        let _ = ep.close();
    }
    if rng_pid != 0 {
        reap_with_grace(rng_pid, SHUTDOWN_GRACE_TICKS);
    }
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
    if matches!(
        driver_id,
        abi::PS2_DRV | abi::I2C_HID_DRV | abi::XHCI_DRV | abi::VIRTIO_INPUT_DRV
    ) {
        super::drivers::set_interactive_sched_class(input_pid);
    }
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
        let usb_audio_active = driver_id == abi::XHCI_DRV
            && sup_audio_ep.is_some_and(|ep| {
                probe_driver_info_words(&Endpoint::from_bootstrap(ep), input_pid)
                    .is_some_and(|w| w[1] > 0)
            });
        let usb_devices_active = driver_id == abi::XHCI_DRV
            && (words[1] > 0 || words[4] > 0 || words[7] != 0 || usb_audio_active);
        return Ok(InputDriverProbe {
            pid: input_pid,
            driver_id,
            sup_ep,
            usb_block_ep: sup_blk_ep,
            usb_net_ep: sup_net_ep,
            usb_audio_ep: sup_audio_ep,
            usb_devices_active,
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
    super::drivers::set_interactive_sched_class(xhci_pid);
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

/// Releases an idle `xhci-drv` instance (0 HID/storage/net/audio devices) on installed-disk
/// laptops that already have native `i2c-hid-drv` or `ps2-drv` input active, freeing the Intel
/// PCH xHCI controller (`00:14.0`, hosting internal CNVi Bluetooth) for `driver-vm-srv`.
pub(super) fn release_idle_xhci_for_driver_vm(
    input_drvs: &mut Vec<InputDriverProbe>,
    xhci_aux: &mut Option<XhciAuxEndpoints>,
    is_live_ramdisk: bool,
) -> bool {
    let Some(xhci_idx) = input_drvs.iter().position(|p| p.driver_id == abi::XHCI_DRV) else {
        return false;
    };
    let xhci_has_devices = input_drvs[xhci_idx].usb_devices_active;
    let has_other_native_input = input_drvs
        .iter()
        .any(|p| p.driver_id == abi::I2C_HID_DRV || p.driver_id == abi::PS2_DRV);
    if !super::driver_vm::should_release_idle_xhci(
        is_live_ramdisk,
        xhci_has_devices,
        has_other_native_input,
    ) {
        return false;
    }
    let mut idle_xhci = input_drvs.remove(xhci_idx);
    if let Some(aux) = xhci_aux.take() {
        idle_xhci.usb_block_ep = idle_xhci.usb_block_ep.or(aux.block_ep);
        idle_xhci.usb_net_ep = idle_xhci.usb_net_ep.or(aux.net_ep);
        idle_xhci.usb_audio_ep = idle_xhci.usb_audio_ep.or(aux.audio_ep);
    }
    teardown_input_probe(idle_xhci);
    true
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
