// SPDX-License-Identifier: Apache-2.0
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

rustic_sdk::entry!(run);

fn run(client_channel: u64, client_pid: u64, reserved: u64) -> u64 {
    rustic_virtio_input_drv::run(client_channel, client_pid, reserved)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    rustic_sdk::process::exit(127)
}
