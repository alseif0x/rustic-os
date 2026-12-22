// SPDX-License-Identifier: Apache-2.0
#![no_std]
#![no_main]

rustic_sdk::entry!(run);

fn run(_: u64, _: u64, _: u64) -> u64 {
    rustic_supervisor::services::run()
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    rustic_sdk::process::exit(127)
}
