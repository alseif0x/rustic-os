// SPDX-License-Identifier: Apache-2.0
#![no_std]
#![no_main]

rustic_sdk::entry!(run);

fn run(channel_token: u64, peer_pid: u64, magic_seed: u64) -> u64 {
    rustic_disk_probe::run(channel_token, peer_pid, magic_seed)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    rustic_sdk::process::exit(127)
}
