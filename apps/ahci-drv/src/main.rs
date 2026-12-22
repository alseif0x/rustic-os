// SPDX-License-Identifier: Apache-2.0
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

rustic_sdk::entry!(run);

fn run(ipc_handle: u64, vmo_handle: u64, reserved: u64) -> u64 {
    rustic_ahci_drv::run(ipc_handle, vmo_handle, reserved)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    rustic_sdk::process::exit(127)
}
