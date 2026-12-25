// SPDX-License-Identifier: Apache-2.0
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

rustic_sdk::entry!(run);

fn run(rbus_ep: u64, arg_vmo: u64, arg_len: u64) -> u64 {
    rustic_rbus_inspector::run(rbus_ep, arg_vmo, arg_len)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    rustic_sdk::process::exit(127)
}
