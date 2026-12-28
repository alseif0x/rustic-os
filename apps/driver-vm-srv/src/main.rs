// SPDX-License-Identifier: Apache-2.0
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::{string::String, vec};
use rustic_driver_vm_srv::{
    persistent::{DriverVmEndpoints, VfsGuestImages, run_persistent_driver_domain_from_vfs},
    protocol::{
        DRV_VM_OP_ATTACH_AUX, DriverDomainReport, normalize_ap_lines_for_rbus,
        normalize_bt_lines_for_rbus, unpack_driver_vm_endpoints4,
    },
    vmm::probe_and_boot_driver_domain_with_aux,
};
use rustic_sdk::{
    abi::runtime as rt_abi,
    ipc::{Endpoint, Message},
    process,
    rbus::{CallRequest, RBusClient, Value},
    vfs::VfsClient,
};

rustic_sdk::entry!(run);

/// Entry point for built-in Ring-3 `driver-vm-srv` (`DRIVER_VM_SRV = 23`).
///
/// Bootstrap arguments provided by `supervisor`:
/// - `rbus_ep`: scoped RBus endpoint granted `service:net` (`READ | WRITE | ADMIN`)
/// - `vfs_ep`: optional read-only VFS endpoint scoped strictly to `/var/pkg`
/// - `packed_ctrl`: packed `(ctrl_ep, net_ep, rpc_ep, blk_ep)` tokens (backwards-compatible with raw `ctrl_ep`)
fn run(rbus_ep: u64, vfs_ep: u64, packed_ctrl: u64) -> u64 {
    let (ctrl_ep, net_ep, rpc_ep, blk_ep) = unpack_driver_vm_endpoints4(packed_ctrl);
    if rbus_ep == 0 {
        close_raw_endpoints(ctrl_ep, net_ep, rpc_ep, blk_ep);
        return 1;
    }

    let mut driver_domain_pkg = false;
    let mut vfs_client = if vfs_ep != 0 {
        VfsClient::connect(vfs_ep).ok()
    } else {
        None
    };
    let mut bz_len = 0usize;
    let mut initrd_len = 0usize;
    if let Some(vfs) = vfs_client.as_mut() {
        driver_domain_pkg = vfs.stat("/var/pkg/driver-domain.rpkg").is_ok();
        if let Ok(st) = vfs.stat("/var/pkg/bzImage")
            && st.size > 0
        {
            bz_len = usize::try_from(st.size).unwrap_or(0);
            if let Ok(ist) = vfs.stat("/var/pkg/initramfs.cpio.gz")
                && ist.size > 0
            {
                initrd_len = usize::try_from(ist.size).unwrap_or(0);
            }
        }
    }

    let Ok(mut rbus) = RBusClient::connect(rbus_ep) else {
        close_raw_endpoints(ctrl_ep, net_ep, rpc_ep, blk_ep);
        return 2;
    };

    if bz_len > 0
        && ctrl_ep != 0
        && let Some(vfs) = vfs_client.as_mut()
    {
        let endpoints = DriverVmEndpoints {
            ctrl_ep: Endpoint::from_bootstrap(ctrl_ep),
            net_ep: (net_ep != 0).then(|| Endpoint::from_bootstrap(net_ep)),
            rpc_ep: (rpc_ep != 0).then(|| Endpoint::from_bootstrap(rpc_ep)),
            blk_ep: (blk_ep != 0).then(|| Endpoint::from_bootstrap(blk_ep)),
            snd_ep: None,
            input_ep: None,
        };
        run_persistent_driver_domain_from_vfs(
            vfs,
            VfsGuestImages {
                bz_path: "/var/pkg/bzImage",
                bz_len,
                initrd_path: (initrd_len > 0).then_some("/var/pkg/initramfs.cpio.gz"),
                initrd_len,
            },
            driver_domain_pkg,
            endpoints,
            |report| publish_reports(&mut rbus, report),
        );
        return 0;
    }

    let (aux_flags, aux_corr) = drain_standby_aux(ctrl_ep);
    let report = probe_and_boot_driver_domain_with_aux(None, driver_domain_pkg, aux_flags);
    if ctrl_ep != 0
        && let Some(corr) = aux_corr
    {
        let has_audio = !report.audio_pci.is_empty() && report.audio_pci != "none";
        let has_input = !report.input_pci.is_empty() && report.input_pci != "none";
        let payload = rt_abi::encode([
            DRV_VM_OP_ATTACH_AUX,
            0,
            u64::from(has_audio),
            u64::from(has_input),
            0,
            0,
            0,
            0,
        ]);
        if let Ok(msg) = Message::new(corr, &payload) {
            let _ = Endpoint::from_bootstrap(ctrl_ep).send(&msg);
        }
    }
    publish_reports(&mut rbus, &report);

    close_raw_endpoints(ctrl_ep, net_ep, rpc_ep, blk_ep);
    0
}

fn drain_standby_aux(ctrl_ep: u64) -> (u64, Option<u64>) {
    if ctrl_ep == 0 {
        return (0, None);
    }
    let ep = Endpoint::from_bootstrap(ctrl_ep);
    let mut aux_flags = 0u64;
    let mut corr = None;
    while let Ok(msg) = ep.receive() {
        if let Ok(words) = rt_abi::decode(msg.payload())
            && words[0] == DRV_VM_OP_ATTACH_AUX
        {
            for tok in [words[1], words[2]] {
                if tok != 0 {
                    let _ = Endpoint::from_bootstrap(tok).close();
                }
            }
            aux_flags = words[3];
            corr = Some(msg.correlation());
        }
    }
    (aux_flags, corr)
}

fn close_raw_endpoints(ctrl_ep: u64, net_ep: u64, rpc_ep: u64, blk_ep: u64) {
    for raw in [ctrl_ep, net_ep, rpc_ep, blk_ep] {
        if raw != 0 {
            let _ = Endpoint::from_bootstrap(raw).close();
        }
    }
}

fn publish_reports(rbus: &mut RBusClient, report: &DriverDomainReport) {
    let req = CallRequest {
        service: String::from("net"),
        action: String::from("set_wifi_domain"),
        resource: String::from("service:net"),
        args: vec![
            (
                String::from("vtx_supported"),
                Value::Bool(report.vtx_supported),
            ),
            (
                String::from("ept_supported"),
                Value::Bool(report.ept_supported),
            ),
            (String::from("vtd_enabled"), Value::Bool(report.vtd_enabled)),
            (String::from("vm_running"), Value::Bool(report.vm_running)),
            (
                String::from("driver_domain_pkg"),
                Value::Bool(report.driver_domain_pkg),
            ),
            (String::from("bt_enabled"), Value::Bool(report.bt_enabled)),
            (String::from("guest_exits"), Value::U64(report.guest_exits)),
            (String::from("backend"), Value::Str(report.backend.clone())),
            (
                String::from("pci_device"),
                Value::Str(report.pci_device.clone()),
            ),
            (
                String::from("guest_log"),
                Value::Str(tail_utf8(&report.guest_log, 256)),
            ),
            (
                String::from("networks"),
                Value::Str(normalize_ap_lines_for_rbus(&report.networks_encoded)),
            ),
            (
                String::from("guest_kind"),
                Value::Str(report.guest_kind.clone()),
            ),
            (
                String::from("virtio_mmio_exits"),
                Value::U64(report.virtio_mmio_exits),
            ),
            (String::from("tx_frames"), Value::U64(report.tx_frames)),
            (String::from("rx_frames"), Value::U64(report.rx_frames)),
            (
                String::from("vmresume_count"),
                Value::U64(report.vmresume_count),
            ),
            (
                String::from("virtio_mac"),
                Value::Str(report.virtio_mac.clone()),
            ),
            (
                String::from("dd_agent_ready"),
                Value::Bool(report.dd_agent_ready),
            ),
            (
                String::from("dd_kernel_ver"),
                Value::Str(head_utf8(&report.dd_kernel_ver, 64)),
            ),
            (
                String::from("l2_bridged_tx"),
                Value::U64(report.l2_bridged_tx),
            ),
            (
                String::from("l2_bridged_rx"),
                Value::U64(report.l2_bridged_rx),
            ),
            (
                String::from("restart_count"),
                Value::U64(report.restart_count),
            ),
            (
                String::from("net_kind"),
                Value::Str(if report.net_kind.is_empty() {
                    String::from("none")
                } else {
                    head_utf8(&report.net_kind, 32)
                }),
            ),
            (
                String::from("storage_pci"),
                Value::Str(if report.storage_pci.is_empty() {
                    String::from("none")
                } else {
                    head_utf8(&report.storage_pci, 64)
                }),
            ),
            (
                String::from("storage_sectors"),
                Value::U64(report.storage_sectors),
            ),
            (
                String::from("storage_model"),
                Value::Str(if report.storage_model.is_empty() {
                    String::from("none")
                } else {
                    head_utf8(&report.storage_model, 64)
                }),
            ),
            (
                String::from("audio_pci"),
                Value::Str(if report.audio_pci.is_empty() {
                    String::from("none")
                } else {
                    head_utf8(&report.audio_pci, 64)
                }),
            ),
            (
                String::from("audio_streams"),
                Value::U64(report.audio_streams),
            ),
            (
                String::from("input_pci"),
                Value::Str(if report.input_pci.is_empty() {
                    String::from("none")
                } else {
                    head_utf8(&report.input_pci, 64)
                }),
            ),
            (
                String::from("input_devices"),
                Value::U64(report.input_devices),
            ),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let _ = rbus.call(&req);

    let bt_req = CallRequest {
        service: String::from("net"),
        action: String::from("set_bt_domain"),
        resource: String::from("service:net"),
        args: vec![
            (String::from("enabled"), Value::Bool(report.bt_enabled)),
            (
                String::from("backend"),
                Value::Str(report.bt_backend.clone()),
            ),
            (
                String::from("controller_addr"),
                Value::Str(report.bt_controller_addr.clone()),
            ),
            (String::from("hci_cmds"), Value::U64(report.bt_hci_cmds)),
            (String::from("hci_events"), Value::U64(report.bt_hci_events)),
            (
                String::from("devices"),
                Value::Str(normalize_bt_lines_for_rbus(&report.bt_devices_encoded)),
            ),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let _ = rbus.call(&bt_req);
}

fn head_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return String::from(s);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    String::from(&s[..end])
}

fn tail_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return String::from(s);
    }
    let mut start = s.len() - max_bytes;
    while !s.is_char_boundary(start) {
        start += 1;
    }
    String::from(&s[start..])
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    process::exit(127)
}
