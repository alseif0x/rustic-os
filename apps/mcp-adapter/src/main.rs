// SPDX-License-Identifier: Apache-2.0
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

rustic_sdk::entry!(run);

fn run(vsock_ep: u64, vsock_pid: u64, rbus_ep: u64) -> u64 {
    rustic_mcp_adapter::run(vsock_ep, vsock_pid, rbus_ep)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    rustic_sdk::process::exit(127)
}
