// SPDX-License-Identifier: Apache-2.0
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustic_installer::{
    install::{InstallError, LiveEntry, LiveKind, LiveSource, ProgressSink, install_rusticos},
    target_blk::{CachedTargetDisk, IpcTargetDisk},
};
use rustic_sdk::{
    runtime,
    vfs::{FileKind, OpenFlags, VfsClient},
};

rustic_sdk::entry!(run);

struct ConsoleSink;

impl ProgressSink for ConsoleSink {
    fn log(&mut self, line: &str) {
        let msg = format!("{line}\n");
        let _ = runtime::console_write(msg.as_bytes());
    }
}

struct VfsLiveSource {
    vfs: VfsClient,
}

impl LiveSource for VfsLiveSource {
    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, InstallError> {
        let st = self.vfs.stat(path).map_err(|_| InstallError::SourceRead)?;
        if st.kind != FileKind::File {
            return Err(InstallError::SourceRead);
        }
        let expected = usize::try_from(st.size).map_err(|_| InstallError::SourceRead)?;
        let fd = self
            .vfs
            .open(path, OpenFlags::READ)
            .map_err(|_| InstallError::SourceRead)?;
        // Pre-allocate exact capacity so reading a 4.3 MiB kernel never triggers a 2x realloc.
        let mut out = Vec::new();
        if out.try_reserve_exact(expected).is_err() {
            let _ = self.vfs.close(fd);
            return Err(InstallError::SourceRead);
        }
        let mut chunk = vec![0u8; 65_536];
        loop {
            match self.vfs.read(fd, &mut chunk) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&chunk[..n]),
                Err(_) => {
                    let _ = self.vfs.close(fd);
                    return Err(InstallError::SourceRead);
                }
            }
        }
        let _ = self.vfs.close(fd);
        Ok(out)
    }

    fn readdir(&mut self, path: &str) -> Result<Vec<LiveEntry>, InstallError> {
        let entries = self
            .vfs
            .readdir(path)
            .map_err(|_| InstallError::SourceRead)?;
        Ok(entries
            .into_iter()
            .map(|e| LiveEntry {
                name: e.name,
                kind: if e.kind == FileKind::Directory {
                    LiveKind::Directory
                } else {
                    LiveKind::File
                },
            })
            .collect())
    }

    fn exists(&mut self, path: &str) -> bool {
        self.vfs.stat(path).is_ok()
    }
}

/// Entry point for `/bin/installer.elf`.
///
/// Bootstrap arguments supplied by `supervisor`:
/// - `vfs_ep`: VFS client endpoint to the mounted Live `/` filesystem
/// - `target_blk_ep`: private IPC endpoint to the unmounted target block driver
/// - `target_blk_pid`: PID of the target block driver for sender verification
fn run(vfs_ep: u64, target_blk_ep: u64, target_blk_pid: u64) -> u64 {
    let mut console = ConsoleSink;
    if vfs_ep == 0 || target_blk_ep == 0 {
        console.log("installer: error: missing VFS or target block endpoint");
        return 1;
    }

    let Ok(vfs) = VfsClient::connect(vfs_ep) else {
        console.log("installer: error: failed to connect to Live VFS");
        return 2;
    };
    let Ok(raw_target) = IpcTargetDisk::connect(target_blk_ep, target_blk_pid) else {
        console.log("installer: error: failed to connect to target disk driver");
        return 3;
    };

    let mut source = VfsLiveSource { vfs };
    let mut disk = CachedTargetDisk::new(raw_target);
    let rc = match install_rusticos(&mut disk, &mut source, &mut console) {
        Ok(_) => {
            console
                .log("Installation complete! Eject the ISO and power on from the installed disk.");
            0
        }
        Err(err) => {
            console.log(&format!("installer: FAILED ({err:?})"));
            4
        }
    };
    drop(disk);
    drop(source);
    rc
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    rustic_sdk::process::exit(127)
}
