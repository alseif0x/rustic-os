// SPDX-License-Identifier: Apache-2.0
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::{string::String, vec};
use rustic_driver_vm_srv::vmm::probe_and_boot_driver_domain;
use rustic_sdk::{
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
/// - `_reserved`: 0
fn run(rbus_ep: u64, vfs_ep: u64, _reserved: u64) -> u64 {
    if rbus_ep == 0 {
        return 1;
    }

    let mut driver_domain_pkg = false;
    let mut external_bz: Option<alloc::vec::Vec<u8>> = None;
    let mut external_initrd: Option<alloc::vec::Vec<u8>> = None;
    if vfs_ep != 0
        && let Ok(mut vfs) = VfsClient::connect(vfs_ep)
    {
        driver_domain_pkg = vfs.stat("/var/pkg/driver-domain.rpkg").is_ok();
        if let Ok(bz) = vfs.read_to_vec("/var/pkg/bzImage")
            && !bz.is_empty()
        {
            external_bz = Some(bz);
            if let Ok(initrd) = vfs.read_to_vec("/var/pkg/initramfs.cpio.gz")
                && !initrd.is_empty()
            {
                external_initrd = Some(initrd);
            }
        }
    }

    let report = probe_and_boot_driver_domain(
        external_bz
            .as_deref()
            .map(|bz| (bz, external_initrd.as_deref())),
        driver_domain_pkg,
    );

    let Ok(mut rbus) = RBusClient::connect(rbus_ep) else {
        return 2;
    };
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
            (String::from("backend"), Value::Str(report.backend)),
            (String::from("pci_device"), Value::Str(report.pci_device)),
            (String::from("guest_log"), Value::Str(report.guest_log)),
            (
                String::from("networks"),
                Value::Str(report.networks_encoded),
            ),
            (String::from("guest_kind"), Value::Str(report.guest_kind)),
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
            (String::from("virtio_mac"), Value::Str(report.virtio_mac)),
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
            (String::from("backend"), Value::Str(report.bt_backend)),
            (
                String::from("controller_addr"),
                Value::Str(report.bt_controller_addr),
            ),
            (String::from("hci_cmds"), Value::U64(report.bt_hci_cmds)),
            (String::from("hci_events"), Value::U64(report.bt_hci_events)),
            (
                String::from("devices"),
                Value::Str(report.bt_devices_encoded),
            ),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let _ = rbus.call(&bt_req);
    0
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    process::exit(127)
}
