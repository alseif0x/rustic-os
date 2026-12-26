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

    let driver_domain_pkg = if vfs_ep != 0 {
        VfsClient::connect(vfs_ep)
            .ok()
            .is_some_and(|mut vfs| vfs.stat("/var/pkg/driver-domain.rpkg").is_ok())
    } else {
        false
    };

    let report = probe_and_boot_driver_domain(driver_domain_pkg);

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
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let _ = rbus.call(&req);
    0
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    process::exit(127)
}
