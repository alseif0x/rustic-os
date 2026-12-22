// SPDX-License-Identifier: Apache-2.0
#![no_std]
#![no_main]

rustic_sdk::entry!(run);

fn run(vfs_channel: u64, primary_admin_channel: u64, primary_admin_pid: u64) -> u64 {
    rustic_rbus_broker::run(vfs_channel, primary_admin_channel, primary_admin_pid)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    rustic_sdk::process::exit(127)
}
