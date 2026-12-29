// SPDX-License-Identifier: Apache-2.0
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustic_installer::{
    install::{
        InstallError, InstallPlan, LiveEntry, LiveKind, LiveSource, ProgressSink,
        install_rusticos_with_plan,
    },
    target_blk::{CachedTargetDisk, IpcTargetDisk},
};
use rustic_sdk::{
    runtime,
    vfs::{Fd, FileKind, OpenFlags, VfsClient},
};

rustic_sdk::entry!(run);

struct ConsoleSink;

impl ProgressSink for ConsoleSink {
    fn log(&mut self, line: &str) {
        let msg = format!("{line}\n");
        let _ = runtime::console_write(msg.as_bytes());
    }
}

struct StreamCursor {
    path: String,
    fd: Fd,
    offset: u64,
}

struct VfsLiveSource {
    vfs: VfsClient,
    stream: Option<StreamCursor>,
}

impl VfsLiveSource {
    fn close_stream(&mut self) {
        if let Some(cur) = self.stream.take() {
            let _ = self.vfs.close(cur.fd);
        }
    }
}

impl Drop for VfsLiveSource {
    fn drop(&mut self) {
        self.close_stream();
    }
}

impl LiveSource for VfsLiveSource {
    fn file_size(&mut self, path: &str) -> Result<u64, InstallError> {
        let st = self.vfs.stat(path).map_err(|_| InstallError::SourceRead)?;
        if st.kind != FileKind::File {
            return Err(InstallError::SourceRead);
        }
        Ok(st.size)
    }

    fn read_file_chunk(
        &mut self,
        path: &str,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, InstallError> {
        if buf.is_empty() {
            return Ok(0);
        }
        let reuse = self
            .stream
            .as_ref()
            .is_some_and(|cur| cur.path == path && cur.offset == offset);
        if !reuse {
            self.close_stream();
            let fd = self
                .vfs
                .open(path, OpenFlags::READ)
                .map_err(|_| InstallError::SourceRead)?;
            let mut pos = 0u64;
            if offset > 0 {
                let mut skip_buf = [0u8; 4096];
                while pos < offset {
                    let want = ((offset - pos) as usize).min(skip_buf.len());
                    match self.vfs.read(fd, &mut skip_buf[..want]) {
                        Ok(0) => {
                            let _ = self.vfs.close(fd);
                            return Ok(0);
                        }
                        Ok(n) => pos = pos.saturating_add(n as u64),
                        Err(_) => {
                            let _ = self.vfs.close(fd);
                            return Err(InstallError::SourceRead);
                        }
                    }
                }
            }
            self.stream = Some(StreamCursor {
                path: String::from(path),
                fd,
                offset: pos,
            });
        }

        let fd = self.stream.as_ref().expect("active stream fd").fd;
        let mut total = 0usize;
        while total < buf.len() {
            match self.vfs.read(fd, &mut buf[total..]) {
                Ok(0) => {
                    self.close_stream();
                    break;
                }
                Ok(n) => {
                    total += n;
                    if let Some(cur) = self.stream.as_mut() {
                        cur.offset = cur.offset.saturating_add(n as u64);
                    }
                }
                Err(_) => {
                    self.close_stream();
                    return Err(InstallError::SourceRead);
                }
            }
        }
        Ok(total)
    }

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

    fn report_progress(&mut self, percent: u64, line: &str) {
        let entry = format!("{percent}|{line}\n");
        let _ = self
            .vfs
            .write_all("/tmp/install-progress.txt", entry.as_bytes(), false);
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

    let mut source = VfsLiveSource { vfs, stream: None };
    let plan = source
        .read_file("/tmp/install-plan.cfg")
        .ok()
        .and_then(|raw| String::from_utf8(raw).ok())
        .map(|text| InstallPlan::parse(&text))
        .unwrap_or_default();
    let mut disk = CachedTargetDisk::new(raw_target);
    let rc = match install_rusticos_with_plan(&mut disk, &mut source, &plan, &mut console) {
        Ok(_) => {
            console
                .log("Installation complete! Eject the ISO and power on from the installed disk.");
            0
        }
        Err(err) => {
            source.report_progress(0, &format!("FAILED ({err:?})"));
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
