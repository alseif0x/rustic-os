// SPDX-License-Identifier: Apache-2.0
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

rustic_sdk::entry!(run);

fn run(client_ep: u64, expected_pid: u64, arg2: u64) -> u64 {
    rustic_compositor::run(client_ep, expected_pid, arg2)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    rustic_sdk::process::exit(127)
}
