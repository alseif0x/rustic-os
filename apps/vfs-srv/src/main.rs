// SPDX-License-Identifier: Apache-2.0
#![no_std]
#![no_main]

rustic_sdk::entry!(run);

fn run(blk_channel: u64, blk_pid: u64, client_channel: u64) -> u64 {
    rustic_vfs_srv::run(blk_channel, blk_pid, client_channel)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    rustic_sdk::process::exit(127)
}
