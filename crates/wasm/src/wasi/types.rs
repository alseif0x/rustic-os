// SPDX-License-Identifier: Apache-2.0
//! WASI `wasi_snapshot_preview1` constants, directory entry types, and capability host trait.

use alloc::{string::String, vec::Vec};

/// WASI `errno` values (`wasi_snapshot_preview1`).
pub const ERRNO_SUCCESS: u16 = 0;
pub const ERRNO_ACCES: u16 = 2;
pub const ERRNO_BADF: u16 = 8;
pub const ERRNO_EXIST: u16 = 20;
pub const ERRNO_FAULT: u16 = 21;
pub const ERRNO_FBIG: u16 = 22;
pub const ERRNO_EINVAL: u16 = 28;
pub const ERRNO_IO: u16 = 29;
pub const ERRNO_ISDIR: u16 = 31;
pub const ERRNO_NOENT: u16 = 44;
pub const ERRNO_NOSYS: u16 = 52;
pub const ERRNO_NOTDIR: u16 = 54;
pub const ERRNO_NOTEMPTY: u16 = 55;
pub const ERRNO_OVERFLOW: u16 = 61;
pub const ERRNO_PERM: u16 = 63;

/// WASI `oflags` bitmask (`path_open`).
pub const OFLAGS_CREAT: u32 = 1 << 0;
pub const OFLAGS_DIRECTORY: u32 = 1 << 1;
pub const OFLAGS_EXCL: u32 = 1 << 2;
pub const OFLAGS_TRUNC: u32 = 1 << 3;

/// WASI `fdflags` bitmask (`path_open`, `fd_fdstat_get`, `fd_fdstat_set_flags`).
pub const FDFLAGS_APPEND: u16 = 1 << 0;

/// WASI `filetype` discriminants.
pub const FILETYPE_CHARACTER_DEVICE: u8 = 2;
pub const FILETYPE_DIRECTORY: u8 = 3;
pub const FILETYPE_REGULAR_FILE: u8 = 4;

/// WASI `rights` bitmasks (`wasi_snapshot_preview1`).
pub const RIGHT_FD_DATASYNC: u64 = 1 << 0;
pub const RIGHT_FD_READ: u64 = 1 << 1;
pub const RIGHT_FD_SEEK: u64 = 1 << 2;
pub const RIGHT_FD_FDSTAT_SET_FLAGS: u64 = 1 << 3;
pub const RIGHT_FD_SYNC: u64 = 1 << 4;
pub const RIGHT_FD_TELL: u64 = 1 << 5;
pub const RIGHT_FD_WRITE: u64 = 1 << 6;
pub const RIGHT_FD_ADVISE: u64 = 1 << 7;
pub const RIGHT_FD_ALLOCATE: u64 = 1 << 8;
pub const RIGHT_PATH_CREATE_DIRECTORY: u64 = 1 << 9;
pub const RIGHT_PATH_CREATE_FILE: u64 = 1 << 10;
pub const RIGHT_PATH_OPEN: u64 = 1 << 13;
pub const RIGHT_FD_READDIR: u64 = 1 << 14;
pub const RIGHT_PATH_RENAME_SOURCE: u64 = 1 << 16;
pub const RIGHT_PATH_RENAME_TARGET: u64 = 1 << 17;
pub const RIGHT_PATH_FILESTAT_GET: u64 = 1 << 18;
pub const RIGHT_PATH_FILESTAT_SET_TIMES: u64 = 1 << 20;
pub const RIGHT_FD_FILESTAT_GET: u64 = 1 << 21;
pub const RIGHT_FD_FILESTAT_SET_SIZE: u64 = 1 << 22;
pub const RIGHT_FD_FILESTAT_SET_TIMES: u64 = 1 << 23;
pub const RIGHT_PATH_REMOVE_DIRECTORY: u64 = 1 << 25;
pub const RIGHT_PATH_UNLINK_FILE: u64 = 1 << 26;

pub(super) const RIGHTS_FILE_RO: u64 =
    RIGHT_FD_READ | RIGHT_FD_SEEK | RIGHT_FD_TELL | RIGHT_FD_ADVISE | RIGHT_FD_FILESTAT_GET;

pub(super) const RIGHTS_FILE_RW: u64 = RIGHTS_FILE_RO
    | RIGHT_FD_DATASYNC
    | RIGHT_FD_FDSTAT_SET_FLAGS
    | RIGHT_FD_SYNC
    | RIGHT_FD_WRITE
    | RIGHT_FD_ALLOCATE
    | RIGHT_FD_FILESTAT_SET_SIZE
    | RIGHT_FD_FILESTAT_SET_TIMES;

pub(super) const RIGHTS_DIR_RO: u64 = RIGHT_FD_READ
    | RIGHT_FD_READDIR
    | RIGHT_PATH_OPEN
    | RIGHT_PATH_FILESTAT_GET
    | RIGHT_FD_FILESTAT_GET;

pub(super) const RIGHTS_DIR_RW: u64 = RIGHTS_DIR_RO
    | RIGHT_FD_WRITE
    | RIGHT_FD_SYNC
    | RIGHT_FD_DATASYNC
    | RIGHT_PATH_CREATE_DIRECTORY
    | RIGHT_PATH_CREATE_FILE
    | RIGHT_PATH_RENAME_SOURCE
    | RIGHT_PATH_RENAME_TARGET
    | RIGHT_PATH_FILESTAT_SET_TIMES
    | RIGHT_PATH_REMOVE_DIRECTORY
    | RIGHT_PATH_UNLINK_FILE;

/// Preopened capability root directory file descriptor.
pub const PREOPEN_FD: u32 = 3;
/// Maximum simultaneously open regular file and directory descriptors per sandbox.
pub const MAX_OPEN_FDS: usize = 64;
/// Maximum buffered regular file size inside one WASI sandbox (1 MiB).
pub const MAX_FILE_BYTES: usize = 1024 * 1024;
/// Maximum captured stdout/stderr bytes per sandbox run (64 KiB).
pub const MAX_STDIO_BYTES: usize = 64 * 1024;

/// Maximum graphical RGBA surface bytes accepted per `rustic_ui_v1::ui_present_rgba` call.
pub const MAX_UI_SURFACE_BYTES: usize = 256 * 1024;
/// Maximum `ui_open` window title UTF-8 bytes.
pub const MAX_UI_TITLE_BYTES: usize = 128;

/// Directory entry returned by [`WasiHost::list_dir`] for WASI `fd_readdir`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasiDirEntry {
    pub name: String,
    pub ino: u64,
    pub is_dir: bool,
}

/// Abstract capability host backing a WASI sandbox (implemented over `RBusClient`
/// in Ring-3 `/bin/wasm-run.elf` and mocked in host tests).
pub trait WasiHost {
    fn read_file(&mut self, abs_path: &str) -> Result<Vec<u8>, u16>;
    fn write_file(&mut self, abs_path: &str, data: &[u8]) -> Result<(), u16>;
    fn clock_monotonic_ns(&mut self) -> u64;
    fn clock_realtime_ns(&mut self) -> u64;
    fn fill_random(&mut self, dst: &mut [u8]) -> Result<(), u16>;

    /// Optional metadata lookup returning `(byte_size, is_directory)` for `path_filestat_get`.
    fn stat_file(&mut self, abs_path: &str) -> Result<(u64, bool), u16> {
        self.read_file(abs_path).map(|b| (b.len() as u64, false))
    }

    /// Optional directory listing for `fd_readdir`.
    fn list_dir(&mut self, _abs_path: &str) -> Result<Vec<WasiDirEntry>, u16> {
        Err(ERRNO_NOSYS)
    }

    /// Optional directory creation for `path_create_directory` (requires `allow_write`).
    fn mkdir(&mut self, _abs_path: &str) -> Result<(), u16> {
        Err(ERRNO_NOSYS)
    }

    /// Optional regular file deletion for `path_unlink_file` (requires `allow_write`).
    fn unlink(&mut self, _abs_path: &str) -> Result<(), u16> {
        Err(ERRNO_NOSYS)
    }

    /// Optional empty directory deletion for `path_remove_directory` (requires `allow_write`).
    fn rmdir(&mut self, _abs_path: &str) -> Result<(), u16> {
        Err(ERRNO_NOSYS)
    }

    /// Optional path rename for `path_rename` (requires `allow_write` on both endpoints).
    fn rename(&mut self, _old_abs: &str, _new_abs: &str) -> Result<(), u16> {
        Err(ERRNO_NOSYS)
    }

    /// Optional `rustic_audio_v1` PCM tone synthesis (`service:audio` grant required).
    fn audio_tone(&mut self, _freq_hz: u32, _duration_ms: u32) -> Result<(), u16> {
        Err(ERRNO_NOSYS)
    }

    /// Optional `rustic_audio_v1` 48 kHz 16-bit stereo `S16_LE` streaming PCM write onto mixer
    /// channel `channel` (`0..=3`, `service:audio` grant required). Returns frames written.
    fn audio_pcm_write(
        &mut self,
        _channel: u32,
        _pcm_s16le_48k_stereo: &[u8],
        _flush: bool,
    ) -> Result<u32, u16> {
        Err(ERRNO_NOSYS)
    }

    /// Optional `rustic_ui_v1` graphical window open (`service:ui` grant required).
    fn ui_open(&mut self, _title: &str, _width: u32, _height: u32) -> Result<u32, u16> {
        Err(ERRNO_NOSYS)
    }

    /// Optional `rustic_ui_v1` interactive semantic button registration (`slot` in `1..=4`).
    #[allow(clippy::too_many_arguments)]
    fn ui_set_button(
        &mut self,
        _window_id: u32,
        _slot: u32,
        _x: u32,
        _y: u32,
        _w: u32,
        _h: u32,
        _label: &str,
    ) -> Result<(), u16> {
        Err(ERRNO_NOSYS)
    }

    /// Optional `rustic_ui_v1` RGBA8888 pixel surface presentation (`[R, G, B, A]` per pixel).
    fn ui_present_rgba(
        &mut self,
        _window_id: u32,
        _width: u32,
        _height: u32,
        _rgba: &[u8],
    ) -> Result<(), u16> {
        Err(ERRNO_NOSYS)
    }

    /// Optional `rustic_ui_v1` non-blocking UI event poll.
    /// Returns `(kind, code, x, y)` where `kind`: `0` = none, `1` = click/action, `2` = closed.
    fn ui_poll_event(&mut self, _window_id: u32) -> Result<(u32, u32, u32, u32), u16> {
        Err(ERRNO_NOSYS)
    }

    /// Optional `rustic_ui_v1` cooperative sleep/yield between frames.
    fn ui_sleep_ms(&mut self, _ms: u32) -> Result<(), u16> {
        Ok(())
    }

    /// Optional `rustic_ui_v1` window close.
    fn ui_close(&mut self, _window_id: u32) -> Result<(), u16> {
        Err(ERRNO_NOSYS)
    }
}
