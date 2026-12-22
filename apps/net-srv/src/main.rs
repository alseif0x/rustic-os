// SPDX-License-Identifier: Apache-2.0
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

rustic_sdk::entry!(run);

fn run(net_drv_ep: u64, rng_drv_ep: u64, client_ep: u64) -> u64 {
    rustic_net_srv::run(net_drv_ep, rng_drv_ep, client_ep)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    rustic_sdk::process::exit(127)
}
