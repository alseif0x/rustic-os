// SPDX-License-Identifier: Apache-2.0
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use rustic_sdk::vfs::VfsClient;
use rustic_std::{console_print, console_println, fs};
use rustic_std_smoke::{format_summary, run_std_workload};

rustic_sdk::entry!(run);

const VFS_PAYLOAD: &[u8] = b"rustic-std-smoke-pal-v3\n";

fn vfs_roundtrip(client: &mut VfsClient, dir: &str, path: &str) -> bool {
    let _ = fs::create_dir(client, dir);
    if fs::write(client, path, VFS_PAYLOAD).is_err() {
        return false;
    }
    matches!(fs::read(client, path), Ok(bytes) if bytes == VFS_PAYLOAD)
}

fn run(vfs_ep: u64, _arg1: u64, _arg2: u64) -> u64 {
    let report = match run_std_workload() {
        Ok(r) => r,
        Err(msg) => {
            console_print("M82-STD-APP:ERR ");
            console_println(msg);
            return 1;
        }
    };

    let vfs_ok = if vfs_ep != 0 {
        match VfsClient::connect(vfs_ep) {
            Ok(mut client) => {
                vfs_roundtrip(&mut client, "/tmp", "/tmp/std-smoke.txt")
                    || vfs_roundtrip(&mut client, "/work", "/work/std-smoke.txt")
            }
            Err(_) => false,
        }
    } else {
        false
    };

    let summary = format_summary(&report, vfs_ok);
    console_print(&summary);
    0
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    rustic_sdk::process::exit(127)
}
