// SPDX-License-Identifier: Apache-2.0
#![no_std]
#![no_main]

rustic_sdk::entry!(run);

fn run(control: u64, supervisor: u64, vfs_ep: u64) -> u64 {
    rustic_shell::run(control, supervisor, vfs_ep)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    rustic_sdk::process::exit(127)
}
