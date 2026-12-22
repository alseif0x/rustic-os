// SPDX-License-Identifier: Apache-2.0
#![no_std]
#![no_main]

rustic_sdk::entry!(run);

fn run(client_channel: u64, client_pid: u64, listen_port: u64) -> u64 {
    rustic_virtio_vsock_drv::run(client_channel, client_pid, listen_port)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    rustic_sdk::process::exit(127)
}
