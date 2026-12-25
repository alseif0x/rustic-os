// SPDX-License-Identifier: Apache-2.0
//! Unit tests for WASI Preview 1 syscalls, directory enumeration, rename/rmdir,
//! env/args propagation, and capability path confinement.

use alloc::{collections::BTreeMap, string::String, vec, vec::Vec};

use crate::vm::{HostDispatcher, Val};

use super::*;

struct ExtendedMockHost {
    files: BTreeMap<String, Vec<u8>>,
    dirs: Vec<String>,
    tones: Vec<(u32, u32)>,
    buttons: Vec<(u32, u32, String)>,
    slept_ms: Vec<u32>,
}

impl ExtendedMockHost {
    fn new() -> Self {
        Self {
            files: BTreeMap::new(),
            dirs: vec![String::from("/work")],
            tones: Vec::new(),
            buttons: Vec::new(),
            slept_ms: Vec::new(),
        }
    }
}

impl WasiHost for ExtendedMockHost {
    fn read_file(&mut self, abs_path: &str) -> Result<Vec<u8>, u16> {
        self.files.get(abs_path).cloned().ok_or(ERRNO_NOENT)
    }

    fn write_file(&mut self, abs_path: &str, data: &[u8]) -> Result<(), u16> {
        self.files.insert(String::from(abs_path), data.to_vec());
        Ok(())
    }

    fn stat_file(&mut self, abs_path: &str) -> Result<(u64, bool), u16> {
        if let Some(bytes) = self.files.get(abs_path) {
            Ok((bytes.len() as u64, false))
        } else if self.dirs.iter().any(|d| d == abs_path) {
            Ok((0, true))
        } else {
            Err(ERRNO_NOENT)
        }
    }

    fn list_dir(&mut self, abs_path: &str) -> Result<Vec<WasiDirEntry>, u16> {
        if !self.dirs.iter().any(|d| d == abs_path) {
            return Err(ERRNO_NOENT);
        }
        let prefix = if abs_path == "/" {
            String::from("/")
        } else {
            alloc::format!("{abs_path}/")
        };
        let mut out = Vec::new();
        let mut ino = 10u64;
        for d in &self.dirs {
            if let Some(rest) = d.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                out.push(WasiDirEntry {
                    name: String::from(rest),
                    ino,
                    is_dir: true,
                });
                ino += 1;
            }
        }
        for path in self.files.keys() {
            if let Some(rest) = path.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                out.push(WasiDirEntry {
                    name: String::from(rest),
                    ino,
                    is_dir: false,
                });
                ino += 1;
            }
        }
        Ok(out)
    }

    fn mkdir(&mut self, abs_path: &str) -> Result<(), u16> {
        if !self.dirs.iter().any(|d| d == abs_path) {
            self.dirs.push(String::from(abs_path));
        }
        Ok(())
    }

    fn unlink(&mut self, abs_path: &str) -> Result<(), u16> {
        self.files.remove(abs_path).map(|_| ()).ok_or(ERRNO_NOENT)
    }

    fn rmdir(&mut self, abs_path: &str) -> Result<(), u16> {
        let pos = self
            .dirs
            .iter()
            .position(|d| d == abs_path)
            .ok_or(ERRNO_NOENT)?;
        let prefix = alloc::format!("{abs_path}/");
        if self.files.keys().any(|k| k.starts_with(&prefix))
            || self.dirs.iter().any(|d| d.starts_with(&prefix))
        {
            return Err(ERRNO_NOTEMPTY);
        }
        self.dirs.remove(pos);
        Ok(())
    }

    fn rename(&mut self, old_abs: &str, new_abs: &str) -> Result<(), u16> {
        if let Some(bytes) = self.files.remove(old_abs) {
            self.files.insert(String::from(new_abs), bytes);
            return Ok(());
        }
        if let Some(pos) = self.dirs.iter().position(|d| d == old_abs) {
            self.dirs[pos] = String::from(new_abs);
            return Ok(());
        }
        Err(ERRNO_NOENT)
    }

    fn clock_monotonic_ns(&mut self) -> u64 {
        10_000_000
    }

    fn clock_realtime_ns(&mut self) -> u64 {
        1_780_000_000_000_000_000
    }

    fn fill_random(&mut self, dst: &mut [u8]) -> Result<(), u16> {
        dst.fill(0x5A);
        Ok(())
    }

    fn ui_sleep_ms(&mut self, ms: u32) -> Result<(), u16> {
        self.slept_ms.push(ms);
        Ok(())
    }

    fn audio_tone(&mut self, freq_hz: u32, duration_ms: u32) -> Result<(), u16> {
        self.tones.push((freq_hz, duration_ms));
        Ok(())
    }

    fn audio_pcm_write(
        &mut self,
        channel: u32,
        pcm_s16le_48k_stereo: &[u8],
        flush: bool,
    ) -> Result<u32, u16> {
        self.tones.push((
            channel,
            (pcm_s16le_48k_stereo.len() as u32) | u32::from(flush),
        ));
        Ok((pcm_s16le_48k_stereo.len() / 4) as u32)
    }

    fn ui_set_button(
        &mut self,
        win_id: u32,
        slot: u32,
        _x: u32,
        _y: u32,
        _w: u32,
        _h: u32,
        label: &str,
    ) -> Result<(), u16> {
        self.buttons.push((win_id, slot, String::from(label)));
        Ok(())
    }
}

#[test]
fn extended_wasi_preview1_syscalls_and_audio_ui_extensions_enforce_capabilities() {
    let mut host = ExtendedMockHost::new();
    host.files
        .insert(String::from("/work/hello.txt"), b"rustic-m46".to_vec());
    let mut ctx = WasiContext::with_env(
        host,
        vec![String::from("app.wasm"), String::from("--mode")],
        vec![String::from("USER=rustic"), String::from("PWD=/work")],
        String::from("/work"),
        true,
    );
    let mut mem = vec![0u8; 4096];

    // 0. environ_sizes_get & environ_get return populated KEY=VALUE strings.
    let rc = ctx
        .call_import(
            "wasi_snapshot_preview1",
            "environ_sizes_get",
            &[Val::I32(16), Val::I32(20)],
            &mut mem,
        )
        .unwrap();
    assert_eq!(rc, Some(Val::I32(0)));
    assert_eq!(u32::from_le_bytes(mem[16..20].try_into().unwrap()), 2);
    assert_eq!(u32::from_le_bytes(mem[20..24].try_into().unwrap()), 22);
    let rc = ctx
        .call_import(
            "wasi_snapshot_preview1",
            "environ_get",
            &[Val::I32(32), Val::I32(48)],
            &mut mem,
        )
        .unwrap();
    assert_eq!(rc, Some(Val::I32(0)));
    assert_eq!(&mem[48..60], b"USER=rustic\0");
    assert_eq!(&mem[60..70], b"PWD=/work\0");

    // 1. clock_res_get returns 1ms (1_000_000 ns)
    let rc = ctx
        .call_import(
            "wasi_snapshot_preview1",
            "clock_res_get",
            &[Val::I32(1), Val::I32(64)],
            &mut mem,
        )
        .unwrap();
    assert_eq!(rc, Some(Val::I32(0)));
    assert_eq!(
        u64::from_le_bytes(mem[64..72].try_into().unwrap()),
        1_000_000
    );

    // 2. path_create_directory + path_filestat_get + fd_readdir + path_rename + path_remove_directory
    mem[128..131].copy_from_slice(b"sub");
    let rc = ctx
        .call_import(
            "wasi_snapshot_preview1",
            "path_create_directory",
            &[Val::I32(3), Val::I32(128), Val::I32(3)],
            &mut mem,
        )
        .unwrap();
    assert_eq!(rc, Some(Val::I32(0)));

    // fd_readdir on PREOPEN_FD lists both `hello.txt` (file) and `sub` (dir)
    let rc = ctx
        .call_import(
            "wasi_snapshot_preview1",
            "fd_readdir",
            &[
                Val::I32(3),
                Val::I32(1024),
                Val::I32(256),
                Val::I64(0),
                Val::I32(1000),
            ],
            &mut mem,
        )
        .unwrap();
    assert_eq!(rc, Some(Val::I32(0)));
    let used = u32::from_le_bytes(mem[1000..1004].try_into().unwrap()) as usize;
    assert_eq!(used, (24 + 9) + (24 + 3));
    assert_eq!(&mem[1024 + 24..1024 + 24 + 9], b"hello.txt");
    assert_eq!(mem[1024 + 20], FILETYPE_REGULAR_FILE);
    assert_eq!(&mem[1024 + 33 + 24..1024 + 33 + 24 + 3], b"sub");
    assert_eq!(mem[1024 + 33 + 20], FILETYPE_DIRECTORY);

    // path_rename `hello.txt` -> `renamed.txt` and back
    mem[160..169].copy_from_slice(b"hello.txt");
    mem[200..211].copy_from_slice(b"renamed.txt");
    let rc = ctx
        .call_import(
            "wasi_snapshot_preview1",
            "path_rename",
            &[
                Val::I32(3),
                Val::I32(160),
                Val::I32(9),
                Val::I32(3),
                Val::I32(200),
                Val::I32(11),
            ],
            &mut mem,
        )
        .unwrap();
    assert_eq!(rc, Some(Val::I32(0)));
    let rc = ctx
        .call_import(
            "wasi_snapshot_preview1",
            "path_rename",
            &[
                Val::I32(3),
                Val::I32(200),
                Val::I32(11),
                Val::I32(3),
                Val::I32(160),
                Val::I32(9),
            ],
            &mut mem,
        )
        .unwrap();
    assert_eq!(rc, Some(Val::I32(0)));

    // path_remove_directory removes empty `sub`
    let rc = ctx
        .call_import(
            "wasi_snapshot_preview1",
            "path_remove_directory",
            &[Val::I32(3), Val::I32(128), Val::I32(3)],
            &mut mem,
        )
        .unwrap();
    assert_eq!(rc, Some(Val::I32(0)));

    // Traversal denial
    mem[180..192].copy_from_slice(b"../etc/hosts");
    let rc = ctx
        .call_import(
            "wasi_snapshot_preview1",
            "path_unlink_file",
            &[Val::I32(3), Val::I32(180), Val::I32(12)],
            &mut mem,
        )
        .unwrap();
    assert_eq!(rc, Some(Val::I32(i32::from(ERRNO_ACCES))));

    // 3. path_open + fd_advise + fd_allocate + fd_filestat_get + fd_read + fd_tell + fd_sync + fd_close
    let rc = ctx
        .call_import(
            "wasi_snapshot_preview1",
            "path_open",
            &[
                Val::I32(3),
                Val::I32(0),
                Val::I32(160),
                Val::I32(9),
                Val::I32(0),
                Val::I64((RIGHT_FD_READ | RIGHT_FD_WRITE) as i64),
                Val::I64(RIGHT_FD_READ as i64),
                Val::I32(0),
                Val::I32(320),
            ],
            &mut mem,
        )
        .unwrap();
    assert_eq!(rc, Some(Val::I32(0)));
    let fd = i32::from_le_bytes(mem[320..324].try_into().unwrap());
    assert!(fd >= 4);

    let rc = ctx
        .call_import(
            "wasi_snapshot_preview1",
            "fd_advise",
            &[Val::I32(fd), Val::I64(0), Val::I64(10), Val::I32(1)],
            &mut mem,
        )
        .unwrap();
    assert_eq!(rc, Some(Val::I32(0)));

    let rc = ctx
        .call_import(
            "wasi_snapshot_preview1",
            "fd_allocate",
            &[Val::I32(fd), Val::I64(10), Val::I64(6)],
            &mut mem,
        )
        .unwrap();
    assert_eq!(rc, Some(Val::I32(0)));

    let rc = ctx
        .call_import(
            "wasi_snapshot_preview1",
            "fd_filestat_get",
            &[Val::I32(fd), Val::I32(384)],
            &mut mem,
        )
        .unwrap();
    assert_eq!(rc, Some(Val::I32(0)));
    assert_eq!(
        u64::from_le_bytes(mem[384 + 32..384 + 40].try_into().unwrap()),
        16
    );

    // Read 6 bytes -> fd_tell reports offset 6
    mem[512..516].copy_from_slice(&600u32.to_le_bytes());
    mem[516..520].copy_from_slice(&6u32.to_le_bytes());
    let rc = ctx
        .call_import(
            "wasi_snapshot_preview1",
            "fd_read",
            &[Val::I32(fd), Val::I32(512), Val::I32(1), Val::I32(524)],
            &mut mem,
        )
        .unwrap();
    assert_eq!(rc, Some(Val::I32(0)));
    assert_eq!(&mem[600..606], b"rustic");

    let rc = ctx
        .call_import(
            "wasi_snapshot_preview1",
            "fd_tell",
            &[Val::I32(fd), Val::I32(540)],
            &mut mem,
        )
        .unwrap();
    assert_eq!(rc, Some(Val::I32(0)));
    assert_eq!(u64::from_le_bytes(mem[540..548].try_into().unwrap()), 6);

    let _ = ctx
        .call_import(
            "wasi_snapshot_preview1",
            "fd_sync",
            &[Val::I32(fd)],
            &mut mem,
        )
        .unwrap();
    let _ = ctx
        .call_import(
            "wasi_snapshot_preview1",
            "fd_close",
            &[Val::I32(fd)],
            &mut mem,
        )
        .unwrap();
    let rc = ctx
        .call_import(
            "wasi_snapshot_preview1",
            "path_unlink_file",
            &[Val::I32(3), Val::I32(160), Val::I32(9)],
            &mut mem,
        )
        .unwrap();
    assert_eq!(rc, Some(Val::I32(0)));

    // 4. poll_oneoff clock subscription (15ms sleep) -> 1 ready event
    mem[700..708].copy_from_slice(&0xCAFEu64.to_le_bytes());
    mem[708] = 0;
    mem[716..720].copy_from_slice(&1u32.to_le_bytes());
    mem[724..732].copy_from_slice(&15_000_000u64.to_le_bytes());
    let rc = ctx
        .call_import(
            "wasi_snapshot_preview1",
            "poll_oneoff",
            &[Val::I32(700), Val::I32(800), Val::I32(1), Val::I32(864)],
            &mut mem,
        )
        .unwrap();
    assert_eq!(rc, Some(Val::I32(0)));
    assert_eq!(u32::from_le_bytes(mem[864..868].try_into().unwrap()), 1);

    // 5. rustic_audio_v1 & rustic_ui_v1
    let rc = ctx
        .call_import(
            "rustic_audio_v1",
            "audio_tone",
            &[Val::I32(440), Val::I32(120)],
            &mut mem,
        )
        .unwrap();
    assert_eq!(rc, Some(Val::I32(0)));
    mem[920..936].copy_from_slice(&[
        0x00, 0x20, 0x00, 0xE0, 0x00, 0x20, 0x00, 0xE0, 0x00, 0x10, 0x00, 0xF0, 0x00, 0x10, 0x00,
        0xF0,
    ]);
    let _ = ctx
        .call_import(
            "rustic_audio_v1",
            "audio_pcm_write",
            &[Val::I32(920), Val::I32(16)],
            &mut mem,
        )
        .unwrap();
    let _ = ctx
        .call_import(
            "rustic_audio_v1",
            "audio_pcm_write_ch",
            &[Val::I32(2), Val::I32(920), Val::I32(16), Val::I32(0)],
            &mut mem,
        )
        .unwrap();
    let bad = ctx
        .call_import(
            "rustic_audio_v1",
            "audio_pcm_write",
            &[Val::I32(920), Val::I32(3)],
            &mut mem,
        )
        .unwrap();
    assert_eq!(bad, Some(Val::I32(i32::from(ERRNO_EINVAL))));
    mem[900..905].copy_from_slice(b"PadC4");
    let rc = ctx
        .call_import(
            "rustic_ui_v1",
            "ui_set_button",
            &[
                Val::I32(7),
                Val::I32(1),
                Val::I32(4),
                Val::I32(16),
                Val::I32(20),
                Val::I32(34),
                Val::I32(900),
                Val::I32(5),
            ],
            &mut mem,
        )
        .unwrap();
    assert_eq!(rc, Some(Val::I32(0)));

    let host = ctx.into_host();
    assert!(!host.dirs.iter().any(|d| d == "/work/sub"));
    assert!(!host.files.contains_key("/work/hello.txt"));
    assert_eq!(host.slept_ms, vec![15]);
    assert_eq!(host.tones, vec![(440, 120), (0, 17), (2, 16)]);
    assert_eq!(host.buttons, vec![(7, 1, String::from("PadC4"))]);
}
