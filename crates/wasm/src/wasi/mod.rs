// SPDX-License-Identifier: Apache-2.0
//! Capability-sandboxed WASI `wasi_snapshot_preview1` host bridge mapped onto `RBus`.
//!
//! Zero ambient authority: every path operation is canonicalized strictly inside
//! `preopen_dir` (rejecting `..`, leading `/`, `\`, and NUL escapes with `ERRNO_ACCES`)
//! and forwarded to [`WasiHost`], which enforces kernel-authenticated `ADR-0002` grants.

mod fs;
#[cfg(test)]
mod tests;
pub mod types;

use alloc::{collections::BTreeMap, format, string::String, vec::Vec};

use crate::vm::{HostDispatcher, Trap, Val};

pub use types::*;

pub(super) struct OpenFile {
    pub(super) abs_path: String,
    pub(super) data: Vec<u8>,
    pub(super) cursor: usize,
    pub(super) writable: bool,
    pub(super) append: bool,
    pub(super) dirty: bool,
}

pub(super) enum OpenEntry {
    File(OpenFile),
    Dir { abs_path: String },
}

/// Stateful WASI `wasi_snapshot_preview1` environment attached to a WASM [`Instance`](crate::vm::Instance).
pub struct WasiContext<H: WasiHost> {
    pub(super) host: H,
    args: Vec<String>,
    env: Vec<String>,
    pub(super) preopen_dir: String,
    pub(super) allow_write: bool,
    pub(super) open_entries: BTreeMap<u32, OpenEntry>,
    next_fd: u32,
    pub(super) stdout: Vec<u8>,
    pub(super) stderr: Vec<u8>,
}

impl<H: WasiHost> WasiContext<H> {
    pub fn new(host: H, args: Vec<String>, preopen_dir: String, allow_write: bool) -> Self {
        Self::with_env(host, args, Vec::new(), preopen_dir, allow_write)
    }

    pub fn with_env(
        host: H,
        args: Vec<String>,
        env: Vec<String>,
        preopen_dir: String,
        allow_write: bool,
    ) -> Self {
        let normalized_root = normalize_root(&preopen_dir);
        Self {
            host,
            args,
            env,
            preopen_dir: normalized_root,
            allow_write,
            open_entries: BTreeMap::new(),
            next_fd: PREOPEN_FD + 1,
            stdout: Vec::new(),
            stderr: Vec::new(),
        }
    }

    pub fn stdout(&self) -> &[u8] {
        &self.stdout
    }

    pub fn stderr(&self) -> &[u8] {
        &self.stderr
    }

    pub fn into_host(self) -> H {
        self.host
    }

    pub(super) fn alloc_fd(&mut self) -> u32 {
        while self.open_entries.contains_key(&self.next_fd) || self.next_fd <= PREOPEN_FD {
            self.next_fd = self.next_fd.saturating_add(1);
        }
        let fd = self.next_fd;
        self.next_fd = self.next_fd.saturating_add(1);
        fd
    }

    pub(super) fn write_u16(memory: &mut [u8], ptr: u32, val: u16) -> Result<(), u16> {
        let p = ptr as usize;
        let end = p.checked_add(2).ok_or(ERRNO_FAULT)?;
        let dst = memory.get_mut(p..end).ok_or(ERRNO_FAULT)?;
        dst.copy_from_slice(&val.to_le_bytes());
        Ok(())
    }

    pub(super) fn write_u32(memory: &mut [u8], ptr: u32, val: u32) -> Result<(), u16> {
        let p = ptr as usize;
        let end = p.checked_add(4).ok_or(ERRNO_FAULT)?;
        let dst = memory.get_mut(p..end).ok_or(ERRNO_FAULT)?;
        dst.copy_from_slice(&val.to_le_bytes());
        Ok(())
    }

    pub(super) fn write_u64(memory: &mut [u8], ptr: u32, val: u64) -> Result<(), u16> {
        let p = ptr as usize;
        let end = p.checked_add(8).ok_or(ERRNO_FAULT)?;
        let dst = memory.get_mut(p..end).ok_or(ERRNO_FAULT)?;
        dst.copy_from_slice(&val.to_le_bytes());
        Ok(())
    }

    pub(super) fn read_u32(memory: &[u8], ptr: u32) -> Result<u32, u16> {
        let p = ptr as usize;
        let end = p.checked_add(4).ok_or(ERRNO_FAULT)?;
        let src = memory.get(p..end).ok_or(ERRNO_FAULT)?;
        Ok(u32::from_le_bytes([src[0], src[1], src[2], src[3]]))
    }

    pub(super) fn write_filestat(
        memory: &mut [u8],
        ptr: u32,
        filetype: u8,
        size: u64,
    ) -> Result<(), u16> {
        let start = ptr as usize;
        let end = start.checked_add(64).ok_or(ERRNO_FAULT)?;
        if end > memory.len() {
            return Err(ERRNO_FAULT);
        }
        memory[start..end].fill(0);
        memory[start + 16] = filetype;
        Self::write_u64(memory, ptr.wrapping_add(24), 1)?;
        Self::write_u64(memory, ptr.wrapping_add(32), size)?;
        Ok(())
    }

    fn write_string_table(
        items: &[String],
        mut ptrs_addr: u32,
        mut buf_addr: u32,
        memory: &mut [u8],
    ) -> u16 {
        for item in items {
            if Self::write_u32(memory, ptrs_addr, buf_addr).is_err() {
                return ERRNO_FAULT;
            }
            ptrs_addr = ptrs_addr.wrapping_add(4);
            let bytes = item.as_bytes();
            let start = buf_addr as usize;
            let Some(end) = start.checked_add(bytes.len() + 1) else {
                return ERRNO_FAULT;
            };
            let Some(dst) = memory.get_mut(start..end) else {
                return ERRNO_FAULT;
            };
            dst[..bytes.len()].copy_from_slice(bytes);
            dst[bytes.len()] = 0;
            buf_addr = buf_addr.wrapping_add((bytes.len() + 1) as u32);
        }
        ERRNO_SUCCESS
    }

    fn handle_args_sizes_get(&self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let argc_ptr = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let argv_buf_size_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let buf_bytes: usize = self.args.iter().map(|s| s.len() + 1).sum();
        if Self::write_u32(memory, argc_ptr, self.args.len() as u32).is_err()
            || Self::write_u32(memory, argv_buf_size_ptr, buf_bytes as u32).is_err()
        {
            return Ok(ERRNO_FAULT);
        }
        Ok(ERRNO_SUCCESS)
    }

    fn handle_args_get(&self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let argv_ptr = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let buf_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        Ok(Self::write_string_table(
            &self.args, argv_ptr, buf_ptr, memory,
        ))
    }

    fn handle_environ_sizes_get(&self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let count_ptr = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let size_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let buf_bytes: usize = self.env.iter().map(|s| s.len() + 1).sum();
        if Self::write_u32(memory, count_ptr, self.env.len() as u32).is_err()
            || Self::write_u32(memory, size_ptr, buf_bytes as u32).is_err()
        {
            return Ok(ERRNO_FAULT);
        }
        Ok(ERRNO_SUCCESS)
    }

    fn handle_environ_get(&self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let env_ptr = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let buf_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        Ok(Self::write_string_table(
            &self.env, env_ptr, buf_ptr, memory,
        ))
    }

    fn handle_clock_res_get(&self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let clock_id = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let out_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        if clock_id > 3 {
            return Ok(ERRNO_EINVAL);
        }
        if Self::write_u64(memory, out_ptr, 1_000_000).is_err() {
            return Ok(ERRNO_FAULT);
        }
        Ok(ERRNO_SUCCESS)
    }

    fn handle_clock_time_get(&mut self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let clock_id = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let out_ptr = args.get(2).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let ns = match clock_id {
            0 => self.host.clock_realtime_ns(),
            1..=3 => self.host.clock_monotonic_ns(),
            _ => return Ok(ERRNO_EINVAL),
        };
        if Self::write_u64(memory, out_ptr, ns).is_err() {
            return Ok(ERRNO_FAULT);
        }
        Ok(ERRNO_SUCCESS)
    }

    fn handle_random_get(&mut self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let buf_ptr = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let buf_len = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let Some(end) = buf_ptr.checked_add(buf_len) else {
            return Ok(ERRNO_FAULT);
        };
        let Some(dst) = memory.get_mut(buf_ptr..end) else {
            return Ok(ERRNO_FAULT);
        };
        match self.host.fill_random(dst) {
            Ok(()) => Ok(ERRNO_SUCCESS),
            Err(errno) => Ok(errno),
        }
    }

    fn handle_poll_oneoff(&mut self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let in_ptr = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let out_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let nsubs = args.get(2).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let nevents_ptr = args.get(3).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        if nsubs == 0 || nsubs > 16 {
            return Ok(ERRNO_EINVAL);
        }
        let Some(in_end) = in_ptr.checked_add(nsubs * 48) else {
            return Ok(ERRNO_FAULT);
        };
        let Some(out_end) = out_ptr.checked_add(nsubs * 32) else {
            return Ok(ERRNO_FAULT);
        };
        if in_end > memory.len() || out_end > memory.len() {
            return Ok(ERRNO_FAULT);
        }
        let mut sleep_ms = 0u32;
        let mut produced = 0u32;
        for idx in 0..nsubs {
            let sub_off = in_ptr + idx * 48;
            let userdata = u64::from_le_bytes(memory[sub_off..sub_off + 8].try_into().unwrap());
            let tag = memory[sub_off + 8];
            if tag == 0 {
                let timeout_ns =
                    u64::from_le_bytes(memory[sub_off + 24..sub_off + 32].try_into().unwrap());
                let ms = ((timeout_ns / 1_000_000) as u32).clamp(1, 500);
                sleep_ms = sleep_ms.max(ms);
            }
            let ev_off = out_ptr + (produced as usize) * 32;
            memory[ev_off..ev_off + 32].fill(0);
            memory[ev_off..ev_off + 8].copy_from_slice(&userdata.to_le_bytes());
            memory[ev_off + 10] = tag;
            produced += 1;
        }
        if sleep_ms > 0 {
            let _ = self.host.ui_sleep_ms(sleep_ms);
        }
        if Self::write_u32(memory, nevents_ptr, produced).is_err() {
            return Ok(ERRNO_FAULT);
        }
        Ok(ERRNO_SUCCESS)
    }

    fn handle_ui_open(&mut self, args: &[Val], memory: &[u8]) -> Result<i32, Trap> {
        let title_ptr = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let title_len = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let width = args.get(2).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let height = args.get(3).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        if title_len == 0
            || title_len > MAX_UI_TITLE_BYTES
            || width == 0
            || height == 0
            || width > 640
            || height > 480
        {
            return Ok(-i32::from(ERRNO_EINVAL));
        }
        let Some(end) = title_ptr.checked_add(title_len) else {
            return Ok(-i32::from(ERRNO_FAULT));
        };
        let Some(raw) = memory.get(title_ptr..end) else {
            return Ok(-i32::from(ERRNO_FAULT));
        };
        let Ok(title) = core::str::from_utf8(raw) else {
            return Ok(-i32::from(ERRNO_EINVAL));
        };
        match self.host.ui_open(title, width, height) {
            Ok(win_id) if win_id > 0 && win_id <= i32::MAX as u32 => Ok(win_id as i32),
            Ok(_) => Ok(-i32::from(ERRNO_IO)),
            Err(errno) => Ok(-i32::from(errno)),
        }
    }

    fn handle_ui_present_rgba(&mut self, args: &[Val], memory: &[u8]) -> Result<i32, Trap> {
        let win_id = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let width = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let height = args.get(2).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let buf_ptr = args.get(3).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let buf_len = args.get(4).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let Some(expected) = (width as usize)
            .checked_mul(height as usize)
            .and_then(|px| px.checked_mul(4))
        else {
            return Ok(i32::from(ERRNO_EINVAL));
        };
        if win_id == 0
            || width == 0
            || height == 0
            || width > 640
            || height > 480
            || buf_len != expected
            || buf_len > MAX_UI_SURFACE_BYTES
        {
            return Ok(i32::from(ERRNO_EINVAL));
        }
        let Some(end) = buf_ptr.checked_add(buf_len) else {
            return Ok(i32::from(ERRNO_FAULT));
        };
        let Some(rgba) = memory.get(buf_ptr..end) else {
            return Ok(i32::from(ERRNO_FAULT));
        };
        match self.host.ui_present_rgba(win_id, width, height, rgba) {
            Ok(()) => Ok(i32::from(ERRNO_SUCCESS)),
            Err(errno) => Ok(i32::from(errno)),
        }
    }

    fn handle_ui_poll_event(&mut self, args: &[Val], memory: &mut [u8]) -> Result<i32, Trap> {
        let win_id = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let out_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        if win_id == 0 {
            return Ok(-i32::from(ERRNO_EINVAL));
        }
        match self.host.ui_poll_event(win_id) {
            Ok((kind, code, x, y)) => {
                if out_ptr != 0
                    && (Self::write_u32(memory, out_ptr, kind).is_err()
                        || Self::write_u32(memory, out_ptr.wrapping_add(4), code).is_err()
                        || Self::write_u32(memory, out_ptr.wrapping_add(8), x).is_err()
                        || Self::write_u32(memory, out_ptr.wrapping_add(12), y).is_err())
                {
                    return Ok(-i32::from(ERRNO_FAULT));
                }
                Ok(kind as i32)
            }
            Err(errno) => Ok(-i32::from(errno)),
        }
    }

    fn handle_ui_sleep_ms(&mut self, args: &[Val]) -> Result<i32, Trap> {
        let ms = (args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32).clamp(1, 500);
        match self.host.ui_sleep_ms(ms) {
            Ok(()) => Ok(i32::from(ERRNO_SUCCESS)),
            Err(errno) => Ok(i32::from(errno)),
        }
    }

    fn handle_audio_tone(&mut self, args: &[Val]) -> Result<i32, Trap> {
        let freq_hz = (args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32).clamp(60, 8000);
        let duration_ms = (args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32).clamp(10, 2000);
        match self.host.audio_tone(freq_hz, duration_ms) {
            Ok(()) => Ok(i32::from(ERRNO_SUCCESS)),
            Err(errno) => Ok(i32::from(errno)),
        }
    }

    fn handle_audio_pcm_write(&mut self, args: &[Val], memory: &[u8]) -> Result<i32, Trap> {
        let ptr = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let len = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        self.dispatch_pcm_write(0, ptr, len, true, memory)
    }

    fn handle_audio_pcm_write_ch(&mut self, args: &[Val], memory: &[u8]) -> Result<i32, Trap> {
        let channel = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let len = args.get(2).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let flush = args.get(3).ok_or(Trap::TypeMismatch)?.as_i32()? != 0;
        self.dispatch_pcm_write(channel, ptr, len, flush, memory)
    }

    fn dispatch_pcm_write(
        &mut self,
        channel: u32,
        ptr: usize,
        len: usize,
        flush: bool,
        memory: &[u8],
    ) -> Result<i32, Trap> {
        if channel >= 4 || len == 0 || len > 65_536 || !len.is_multiple_of(4) {
            return Ok(i32::from(ERRNO_EINVAL));
        }
        let Some(end) = ptr.checked_add(len) else {
            return Ok(i32::from(ERRNO_FAULT));
        };
        let Some(pcm) = memory.get(ptr..end) else {
            return Ok(i32::from(ERRNO_FAULT));
        };
        match self.host.audio_pcm_write(channel, pcm, flush) {
            Ok(_) => Ok(i32::from(ERRNO_SUCCESS)),
            Err(errno) => Ok(i32::from(errno)),
        }
    }

    fn handle_ui_set_button(&mut self, args: &[Val], memory: &[u8]) -> Result<i32, Trap> {
        if args.len() < 8 {
            return Err(Trap::TypeMismatch);
        }
        let win_id = args[0].as_i32()? as u32;
        let slot = args[1].as_i32()? as u32;
        let x = args[2].as_i32()? as u32;
        let y = args[3].as_i32()? as u32;
        let w = args[4].as_i32()? as u32;
        let h = args[5].as_i32()? as u32;
        let label_ptr = args[6].as_i32()? as u32 as usize;
        let label_len = args[7].as_i32()? as u32 as usize;
        if win_id == 0 || !(1..=4).contains(&slot) || label_len == 0 || label_len > 48 {
            return Ok(i32::from(ERRNO_EINVAL));
        }
        let Some(end) = label_ptr.checked_add(label_len) else {
            return Ok(i32::from(ERRNO_FAULT));
        };
        let Some(raw) = memory.get(label_ptr..end) else {
            return Ok(i32::from(ERRNO_FAULT));
        };
        let Ok(label) = core::str::from_utf8(raw) else {
            return Ok(i32::from(ERRNO_EINVAL));
        };
        match self.host.ui_set_button(win_id, slot, x, y, w, h, label) {
            Ok(()) => Ok(i32::from(ERRNO_SUCCESS)),
            Err(errno) => Ok(i32::from(errno)),
        }
    }

    fn handle_ui_close(&mut self, args: &[Val]) -> Result<i32, Trap> {
        let win_id = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        if win_id == 0 {
            return Ok(i32::from(ERRNO_EINVAL));
        }
        match self.host.ui_close(win_id) {
            Ok(()) => Ok(i32::from(ERRNO_SUCCESS)),
            Err(errno) => Ok(i32::from(errno)),
        }
    }
}

impl<H: WasiHost> HostDispatcher for WasiContext<H> {
    fn call_import(
        &mut self,
        module: &str,
        name: &str,
        args: &[Val],
        memory: &mut [u8],
    ) -> Result<Option<Val>, Trap> {
        if module == "rustic_audio_v1" {
            let ret = match name {
                "audio_tone" => self.handle_audio_tone(args)?,
                "audio_pcm_write" => self.handle_audio_pcm_write(args, memory)?,
                "audio_pcm_write_ch" => self.handle_audio_pcm_write_ch(args, memory)?,
                _ => return Err(Trap::UnknownImport),
            };
            return Ok(Some(Val::I32(ret)));
        }
        if module == "rustic_ui_v1" {
            let ret = match name {
                "ui_open" => self.handle_ui_open(args, memory)?,
                "ui_present_rgba" => self.handle_ui_present_rgba(args, memory)?,
                "ui_poll_event" => self.handle_ui_poll_event(args, memory)?,
                "ui_sleep_ms" => self.handle_ui_sleep_ms(args)?,
                "ui_close" => self.handle_ui_close(args)?,
                "ui_set_button" => self.handle_ui_set_button(args, memory)?,
                "audio_tone" => self.handle_audio_tone(args)?,
                "audio_pcm_write" => self.handle_audio_pcm_write(args, memory)?,
                "audio_pcm_write_ch" => self.handle_audio_pcm_write_ch(args, memory)?,
                _ => return Err(Trap::UnknownImport),
            };
            return Ok(Some(Val::I32(ret)));
        }
        if module != "wasi_snapshot_preview1" && module != "wasi_unstable" {
            return Err(Trap::UnknownImport);
        }
        if name == "proc_exit" {
            let code = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
            return Err(Trap::Exit(code));
        }
        let errno = match name {
            "args_sizes_get" => self.handle_args_sizes_get(args, memory)?,
            "args_get" => self.handle_args_get(args, memory)?,
            "environ_sizes_get" => self.handle_environ_sizes_get(args, memory)?,
            "environ_get" => self.handle_environ_get(args, memory)?,
            "fd_prestat_get" => self.handle_fd_prestat_get(args, memory)?,
            "fd_prestat_dir_name" => self.handle_fd_prestat_dir_name(args, memory)?,
            "fd_fdstat_get" => self.handle_fd_fdstat_get(args, memory)?,
            "fd_fdstat_set_flags" => self.handle_fd_fdstat_set_flags(args)?,
            "fd_fdstat_set_rights" => self.handle_fd_fdstat_set_rights(args)?,
            "fd_filestat_get" => self.handle_fd_filestat_get(args, memory)?,
            "fd_filestat_set_size" => self.handle_fd_filestat_set_size(args)?,
            "fd_filestat_set_times" => self.handle_fd_filestat_set_times(args)?,
            "fd_advise" => self.handle_fd_advise(args)?,
            "fd_allocate" => self.handle_fd_allocate(args)?,
            "fd_readdir" => self.handle_fd_readdir(args, memory)?,
            "fd_renumber" => self.handle_fd_renumber(args)?,
            "path_filestat_get" => self.handle_path_filestat_get(args, memory)?,
            "path_filestat_set_times" => self.handle_path_filestat_set_times(args, memory)?,
            "path_create_directory" => self.handle_path_create_directory(args, memory)?,
            "path_unlink_file" => self.handle_path_unlink_file(args, memory)?,
            "path_remove_directory" => self.handle_path_remove_directory(args, memory)?,
            "path_rename" => self.handle_path_rename(args, memory)?,
            "path_open" => self.handle_path_open(args, memory)?,
            "fd_write" => self.handle_fd_write(args, memory)?,
            "fd_pwrite" => self.handle_fd_pwrite(args, memory)?,
            "fd_read" => self.handle_fd_read(args, memory)?,
            "fd_pread" => self.handle_fd_pread(args, memory)?,
            "fd_seek" => self.handle_fd_seek(args, memory)?,
            "fd_tell" => self.handle_fd_tell(args, memory)?,
            "fd_sync" | "fd_datasync" => self.handle_fd_sync(args)?,
            "fd_close" => self.handle_fd_close(args)?,
            "clock_res_get" => self.handle_clock_res_get(args, memory)?,
            "clock_time_get" => self.handle_clock_time_get(args, memory)?,
            "random_get" => self.handle_random_get(args, memory)?,
            "poll_oneoff" => self.handle_poll_oneoff(args, memory)?,
            "sched_yield" => ERRNO_SUCCESS,
            _ => ERRNO_NOSYS,
        };
        Ok(Some(Val::I32(i32::from(errno))))
    }
}

fn normalize_root(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        String::from("/")
    } else if trimmed.starts_with('/') {
        String::from(trimmed)
    } else {
        format!("/{trimmed}")
    }
}

/// Strictly canonicalizes a relative WASI path inside `preopen_dir`.
///
/// Rejects NUL bytes, absolute leading `/`, and any `..` traversal component with `ERRNO_ACCES`.
pub fn resolve_wasi_path(preopen_dir: &str, rel_path: &str) -> Result<String, u16> {
    let root = normalize_root(preopen_dir);
    resolve_wasi_path_in_dir(&root, &root, rel_path, false)
}

/// Resolves `rel_path` relative to `base_dir` while strictly confining the result inside `preopen_dir`.
pub(super) fn resolve_wasi_path_in_dir(
    preopen_dir: &str,
    base_dir: &str,
    rel_path: &str,
    allow_self: bool,
) -> Result<String, u16> {
    if rel_path.is_empty()
        || rel_path.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
        || rel_path.starts_with('/')
        || rel_path.contains('\\')
    {
        return Err(ERRNO_ACCES);
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in rel_path.split('/') {
        match seg {
            "" | "." => continue,
            ".." => return Err(ERRNO_ACCES),
            normal => parts.push(normal),
        }
    }
    let root = normalize_root(preopen_dir);
    let base = normalize_root(base_dir);
    if !path_within_root(&root, &base) {
        return Err(ERRNO_ACCES);
    }
    if parts.is_empty() {
        return if allow_self {
            Ok(base)
        } else {
            Err(ERRNO_EINVAL)
        };
    }
    let mut out = if base == "/" { String::new() } else { base };
    for p in parts {
        out.push('/');
        out.push_str(p);
    }
    if !path_within_root(&root, &out) {
        return Err(ERRNO_ACCES);
    }
    Ok(out)
}

fn path_within_root(root: &str, candidate: &str) -> bool {
    if root == "/" {
        return candidate.starts_with('/');
    }
    candidate == root
        || (candidate.starts_with(root) && candidate.as_bytes().get(root.len()) == Some(&b'/'))
}
