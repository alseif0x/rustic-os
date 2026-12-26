// SPDX-License-Identifier: Apache-2.0
#![no_std]
#![no_main]

extern crate alloc;

mod exchange;
mod heap;
mod libc_probe;
mod threads;
mod vm_probe;
mod vmo_ring;
use rustic_sdk::process;
rustic_sdk::entry!(run);

fn run(handle: u64, role: u64, peer: u64) -> u64 {
    if role == 2 {
        return vm_probe::run_privileged();
    }
    let Ok(endpoint) = exchange::run(handle, role, peer) else {
        return 1;
    };
    if let Err(code) = vmo_ring::run(&endpoint, role, peer) {
        return code;
    }
    if endpoint.close().is_err() {
        return 4;
    }
    if role == 0
        && let Err(code) = threads::run()
            .and_then(|()| libc_probe::run())
            .and_then(|()| vm_probe::run_unprivileged())
    {
        return code;
    }
    // The bounded memory summary is reported last: the fixture keeps only the
    // most recent report of each process.
    match heap::run() {
        Err(_) => 2,
        Ok(summary) if process::report(summary).is_err() => 3,
        Ok(_) => 0,
    }
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    process::exit(127)
}
