// SPDX-License-Identifier: Apache-2.0
//! Narrow Ring-3 `#![no_std]` C/POSIX compatibility shim for `x86_64-unknown-rustic`
//! (Servo Readiness Gate G3 — zero kernel modifications).
//!
//! Layers `malloc`/`calloc`/`realloc`/`free`, strict `W^X`-enforcing `mmap`/`munmap`/`mprotect`,
//! futex-backed `pthread_mutex_*`/`pthread_cond_*`/`pthread_create`/`pthread_join`,
//! `clock_gettime`, capability-backed `getrandom`, scoped VFS `FdTable`, and C memory/string
//! routines strictly over RusticOS Ring-3 capabilities (`rustic-sdk` + `rustic-std`).
#![no_std]
#![allow(non_camel_case_types)]

extern crate alloc;

pub mod alloc_shim;
pub mod dlfcn;
mod dlfcn_elf;
pub mod fd;
pub mod math;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod math_abi;
pub mod mman;
pub mod posix;
pub mod pthread;
pub mod setjmp;
pub mod stdio_fmt;
pub mod stdlib_extra;
pub mod string;
pub mod time_cal;
pub mod time_rand;
pub mod ui;

use core::sync::atomic::{AtomicI32, Ordering};

/// C ABI primitive type aliases for `x86_64` SysV LP64.
pub type c_void = core::ffi::c_void;
pub type c_char = i8;
pub type c_int = i32;
pub type c_uint = u32;
pub type c_long = i64;
pub type c_ulong = u64;
pub type size_t = usize;
pub type ssize_t = isize;
pub type off_t = i64;
pub type clockid_t = i32;

/// Standard POSIX `errno` values.
pub const EPERM: c_int = 1;
pub const ENOENT: c_int = 2;
pub const EBADF: c_int = 9;
pub const EAGAIN: c_int = 11;
pub const ENOMEM: c_int = 12;
pub const EACCES: c_int = 13;
pub const EFAULT: c_int = 14;
pub const EBUSY: c_int = 16;
pub const EEXIST: c_int = 17;
pub const EINVAL: c_int = 22;
pub const EMFILE: c_int = 24;
pub const ENOSPC: c_int = 28;
pub const ENOSYS: c_int = 38;
pub const ETIMEDOUT: c_int = 110;

static LAST_ERRNO: AtomicI32 = AtomicI32::new(0);

/// Returns the last recorded POSIX `errno` value.
pub fn errno() -> c_int {
    LAST_ERRNO.load(Ordering::Relaxed)
}

/// Updates the recorded POSIX `errno` value.
pub fn set_errno(val: c_int) {
    LAST_ERRNO.store(val, Ordering::Relaxed);
}

pub use alloc_shim::{rustic_calloc, rustic_free, rustic_malloc, rustic_realloc};
pub use dlfcn::{
    RTLD_GLOBAL, RTLD_LAZY, RTLD_LOCAL, RTLD_NOW, rustic_dlclose, rustic_dlerror, rustic_dlopen,
    rustic_dlopen_bytes, rustic_dlsym,
};
pub use fd::{
    FD_BASE, FdTable, MAX_FDS, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, SEEK_CUR, SEEK_END,
    SEEK_SET,
};
pub use mman::{
    MAP_ANONYMOUS, MAP_FAILED, MAP_PRIVATE, PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE,
    rustic_mmap, rustic_mprotect, rustic_munmap,
};
pub use posix::{
    DIRENT_NAME_MAX, DT_DIR, DT_REG, DT_UNKNOWN, MAX_POSIX_DIRS, MAX_POSIX_FDS, O_APPEND,
    POSIX_FD_BASE, PosixState, RusticDirent, RusticFile, RusticStat, S_IFDIR, S_IFMT, S_IFREG,
};
pub use pthread::{
    MAX_PTHREADS, PTHREAD_COND_INITIALIZER, PTHREAD_MUTEX_INITIALIZER, pthread_cond_t,
    pthread_mutex_t, pthread_t, rustic_pthread_cond_broadcast, rustic_pthread_cond_destroy,
    rustic_pthread_cond_init, rustic_pthread_cond_signal, rustic_pthread_cond_wait,
    rustic_pthread_create, rustic_pthread_join, rustic_pthread_mutex_destroy,
    rustic_pthread_mutex_init, rustic_pthread_mutex_lock, rustic_pthread_mutex_trylock,
    rustic_pthread_mutex_unlock,
};
pub use string::{
    rustic_memcmp, rustic_memcpy, rustic_memmove, rustic_memset, rustic_strcmp, rustic_strlen,
    rustic_strncmp, rustic_strnlen,
};
pub use time_rand::{
    CLOCK_MONOTONIC, CLOCK_REALTIME, EntropyProvider, rustic_clock_gettime, rustic_getrandom,
    timespec,
};

/// Unprefixed C ABI symbol exports enabled strictly on the freestanding RusticOS guest target
/// so host unit tests never collide with host `glibc`.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub(crate) mod c_abi {
    use super::*;

    /// # Safety
    /// Follows C11 `malloc` contract; returned pointer is 16-byte aligned or null.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn malloc(size: size_t) -> *mut c_void {
        rustic_malloc(size)
    }

    /// # Safety
    /// Follows C11 `calloc` contract; returned memory is zero-initialized and 16-byte aligned.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn calloc(nmemb: size_t, size: size_t) -> *mut c_void {
        rustic_calloc(nmemb, size)
    }

    /// # Safety
    /// `ptr` must be null or a live pointer previously returned by `malloc`/`calloc`/`realloc`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn realloc(ptr: *mut c_void, size: size_t) -> *mut c_void {
        // SAFETY: Caller upholds the C11 `realloc` ownership contract.
        unsafe { rustic_realloc(ptr, size) }
    }

    /// # Safety
    /// `ptr` must be null or a live pointer previously returned by `malloc`/`calloc`/`realloc`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn free(ptr: *mut c_void) {
        // SAFETY: Caller upholds the C11 `free` ownership contract.
        unsafe { rustic_free(ptr) }
    }

    /// # Safety
    /// Follows POSIX `mmap` contract with strict RusticOS `W^X` enforcement (`PROT_WRITE|PROT_EXEC` rejected).
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mmap(
        addr: *mut c_void,
        len: size_t,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: off_t,
    ) -> *mut c_void {
        rustic_mmap(addr, len, prot, flags, fd, offset)
    }

    /// # Safety
    /// `addr` and `len` must match an active mapping returned by `mmap`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn munmap(addr: *mut c_void, len: size_t) -> c_int {
        // SAFETY: Caller passes an `mmap`-owned region to unmap.
        unsafe { rustic_munmap(addr, len) }
    }

    /// # Safety
    /// `addr` and `len` must name an active mapping returned by `mmap`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mprotect(addr: *mut c_void, len: size_t, prot: c_int) -> c_int {
        // SAFETY: Caller passes an `mmap`-owned region for `W^X`-validated protection change.
        unsafe { rustic_mprotect(addr, len, prot) }
    }

    /// # Safety
    /// `tp` must be a valid writable pointer to `timespec`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn clock_gettime(clk_id: clockid_t, tp: *mut timespec) -> c_int {
        // SAFETY: Caller guarantees `tp` points to writable `timespec` storage.
        unsafe { rustic_clock_gettime(clk_id, tp) }
    }

    /// # Safety
    /// `mutex` must point to valid `pthread_mutex_t` storage.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn pthread_mutex_init(
        mutex: *mut pthread_mutex_t,
        _attr: *const c_void,
    ) -> c_int {
        // SAFETY: Caller guarantees `mutex` points to writable `pthread_mutex_t` storage.
        unsafe { rustic_pthread_mutex_init(mutex) }
    }

    /// # Safety
    /// `mutex` must point to valid `pthread_mutex_t` storage.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn pthread_mutex_lock(mutex: *mut pthread_mutex_t) -> c_int {
        // SAFETY: Caller guarantees `mutex` is a valid initialized `pthread_mutex_t`.
        unsafe { rustic_pthread_mutex_lock(mutex) }
    }

    /// # Safety
    /// `mutex` must point to valid `pthread_mutex_t` storage.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn pthread_mutex_trylock(mutex: *mut pthread_mutex_t) -> c_int {
        // SAFETY: Caller guarantees `mutex` is a valid initialized `pthread_mutex_t`.
        unsafe { rustic_pthread_mutex_trylock(mutex) }
    }

    /// # Safety
    /// `mutex` must point to valid `pthread_mutex_t` storage held by the caller.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn pthread_mutex_unlock(mutex: *mut pthread_mutex_t) -> c_int {
        // SAFETY: Caller guarantees `mutex` is a valid locked `pthread_mutex_t`.
        unsafe { rustic_pthread_mutex_unlock(mutex) }
    }

    /// # Safety
    /// `mutex` must point to valid unlocked `pthread_mutex_t` storage.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn pthread_mutex_destroy(mutex: *mut pthread_mutex_t) -> c_int {
        // SAFETY: Caller guarantees `mutex` is valid and unlocked.
        unsafe { rustic_pthread_mutex_destroy(mutex) }
    }

    /// # Safety
    /// `cond` must point to writable `pthread_cond_t` storage.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn pthread_cond_init(
        cond: *mut pthread_cond_t,
        _attr: *const c_void,
    ) -> c_int {
        // SAFETY: Caller guarantees `cond` points to writable `pthread_cond_t` storage.
        unsafe { rustic_pthread_cond_init(cond) }
    }

    /// # Safety
    /// `cond` and `mutex` must point to valid initialized pthread objects.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn pthread_cond_wait(
        cond: *mut pthread_cond_t,
        mutex: *mut pthread_mutex_t,
    ) -> c_int {
        // SAFETY: Caller guarantees valid initialized `cond` and locked `mutex`.
        unsafe { rustic_pthread_cond_wait(cond, mutex) }
    }

    /// # Safety
    /// `cond` must point to valid initialized `pthread_cond_t` storage.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn pthread_cond_signal(cond: *mut pthread_cond_t) -> c_int {
        // SAFETY: Caller guarantees `cond` is a valid initialized `pthread_cond_t`.
        unsafe { rustic_pthread_cond_signal(cond) }
    }

    /// # Safety
    /// `cond` must point to valid initialized `pthread_cond_t` storage.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn pthread_cond_broadcast(cond: *mut pthread_cond_t) -> c_int {
        // SAFETY: Caller guarantees `cond` is a valid initialized `pthread_cond_t`.
        unsafe { rustic_pthread_cond_broadcast(cond) }
    }

    /// # Safety
    /// `cond` must point to valid `pthread_cond_t` storage with no waiters.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn pthread_cond_destroy(cond: *mut pthread_cond_t) -> c_int {
        // SAFETY: Caller guarantees `cond` is valid with no active waiters.
        unsafe { rustic_pthread_cond_destroy(cond) }
    }

    /// POSIX `pthread_cond_timedwait(cond, mutex, abstime)`.
    ///
    /// # Safety
    /// `cond` and `mutex` must be valid initialized pointers; `abstime` must be readable.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn pthread_cond_timedwait(
        cond: *mut pthread_cond_t,
        mutex: *mut pthread_mutex_t,
        abstime: *const timespec,
    ) -> c_int {
        if cond.is_null() || mutex.is_null() || abstime.is_null() {
            return EINVAL;
        }
        // SAFETY: Caller guarantees `mutex` is locked by current thread.
        let _ = unsafe { rustic_pthread_mutex_unlock(mutex) };
        ui::guest_sleep_ticks(1);
        // SAFETY: Re-acquiring caller's mutex before returning timeout.
        let _ = unsafe { rustic_pthread_mutex_lock(mutex) };
        ETIMEDOUT
    }

    /// POSIX `pthread_create(thread, attr, start_routine, arg)` backed by Ring-3 kernel threads.
    ///
    /// # Safety
    /// `thread` must point to writable `pthread_t` storage and `start_routine` must be valid.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn pthread_create(
        thread: *mut pthread_t,
        attr: *const c_void,
        start_routine: Option<extern "C" fn(*mut c_void) -> *mut c_void>,
        arg: *mut c_void,
    ) -> c_int {
        let Some(start) = start_routine else {
            return EINVAL;
        };
        // SAFETY: Caller guarantees `thread` is writable and `start(arg)` is valid.
        unsafe { rustic_pthread_create(thread, attr, start, arg) }
    }

    /// POSIX `pthread_join(thread, retval)` reclaiming the worker thread and returning its value.
    ///
    /// # Safety
    /// If non-null, `retval` must point to writable `*mut c_void` storage.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn pthread_join(thread: pthread_t, retval: *mut *mut c_void) -> c_int {
        // SAFETY: Caller guarantees `retval` is null or valid writable storage.
        unsafe { rustic_pthread_join(thread, retval) }
    }

    /// # Safety
    /// `s` must be a valid NUL-terminated C string pointer.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn strlen(s: *const c_char) -> size_t {
        // SAFETY: Caller guarantees `s` is a valid NUL-terminated C string.
        unsafe { rustic_strlen(s) }
    }

    /// # Safety
    /// `s` must be readable for up to `maxlen` bytes or until NUL.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn strnlen(s: *const c_char, maxlen: size_t) -> size_t {
        // SAFETY: Caller guarantees `s` is readable up to `maxlen` bytes or NUL.
        unsafe { rustic_strnlen(s, maxlen) }
    }

    /// # Safety
    /// Both `a` and `b` must point to valid NUL-terminated C strings.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn strcmp(a: *const c_char, b: *const c_char) -> c_int {
        // SAFETY: Caller guarantees `a` and `b` are valid NUL-terminated strings.
        unsafe { rustic_strcmp(a, b) }
    }

    /// # Safety
    /// Both `a` and `b` must be readable for up to `n` bytes or until NUL.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn strncmp(a: *const c_char, b: *const c_char, n: size_t) -> c_int {
        // SAFETY: Caller guarantees `a` and `b` are readable up to `n` bytes or NUL.
        unsafe { rustic_strncmp(a, b, n) }
    }

    /// Returns the last recorded POSIX `errno` value.
    #[unsafe(no_mangle)]
    pub extern "C" fn rustic_errno() -> c_int {
        errno()
    }

    struct NoGuestEntropy;
    impl EntropyProvider for NoGuestEntropy {
        fn fill_random(&mut self, _out: &mut [u8]) -> Result<(), c_int> {
            Err(EAGAIN)
        }
    }

    /// POSIX `getrandom(buf, len, flags)` — fails closed (`-1`, `EAGAIN`) when no
    /// capability-scoped entropy channel is attached to the process.
    ///
    /// # Safety
    /// `buf` must be writable for `len` bytes when `len > 0`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn getrandom(buf: *mut c_void, len: size_t, flags: c_uint) -> ssize_t {
        // SAFETY: Caller guarantees `buf` is valid for `len` writable bytes.
        unsafe { rustic_getrandom::<NoGuestEntropy>(None, buf, len, flags) }
    }

    /// Writes `len` UTF-8/raw bytes from `ptr` to the process console capability.
    ///
    /// # Safety
    /// `ptr` must be valid for reads of `len` bytes.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn rustic_console_write(ptr: *const u8, len: size_t) -> ssize_t {
        if ptr.is_null() && len != 0 {
            set_errno(EFAULT);
            return -1;
        }
        if len == 0 {
            return 0;
        }
        // SAFETY: Caller guarantees `ptr` is valid for reads of `len` bytes.
        let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
        match rustic_sdk::runtime::console_write(bytes) {
            Ok(()) => len as ssize_t,
            Err(_) => {
                set_errno(EACCES);
                -1
            }
        }
    }

    /// Terminates the current Ring-3 process cleanly with exit status `code`.
    #[unsafe(no_mangle)]
    pub extern "C" fn rustic_exit(code: c_int) -> ! {
        rustic_sdk::process::exit(code as u64)
    }

    /// Exposes `rustic_memcpy` under C ABI for freestanding C11 objects.
    ///
    /// # Safety
    /// Follows C11 `memcpy` non-overlapping validity contract.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn rustic_c_memcpy(
        dst: *mut c_void,
        src: *const c_void,
        n: size_t,
    ) -> *mut c_void {
        // SAFETY: Caller guarantees valid non-overlapping buffers of length `n`.
        unsafe { rustic_memcpy(dst, src, n) }
    }

    /// Exposes `rustic_memcmp` under C ABI for freestanding C11 objects.
    ///
    /// # Safety
    /// Follows C11 `memcmp` validity contract.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn rustic_c_memcmp(
        a: *const c_void,
        b: *const c_void,
        n: size_t,
    ) -> c_int {
        // SAFETY: Caller guarantees valid readable buffers of length `n`.
        unsafe { rustic_memcmp(a, b, n) }
    }

    /// Opens an isolated Ring-3 desktop window for a `w x h` canvas scaled by `scale`.
    /// Returns the non-zero `window_id` on success, or `-1` with `errno` set on error.
    ///
    /// # Safety
    /// If non-null, `title` must be a valid NUL-terminated UTF-8/ASCII C string.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn rustic_ui_open(
        title: *const c_char,
        x: c_uint,
        y: c_uint,
        w: c_uint,
        h: c_uint,
        scale: c_uint,
    ) -> i64 {
        let title_str = if title.is_null() {
            "RusticOS C11 App"
        } else {
            // SAFETY: Caller guarantees `title` is a valid NUL-terminated C string.
            let len = unsafe { rustic_strnlen(title, 128) };
            // SAFETY: `title` is readable for `len` bytes.
            let bytes = unsafe { core::slice::from_raw_parts(title.cast::<u8>(), len) };
            core::str::from_utf8(bytes).unwrap_or("RusticOS C11 App")
        };
        match ui::with_guest_bus(|bus| ui::open_window(bus, title_str, x, y, w, h, scale)) {
            Ok(wid) => wid as i64,
            Err(_) => -1,
        }
    }

    /// Presents a `w x h` RGBA8888 pixel buffer (`w * h * 4` bytes) to `win_id`.
    /// Returns `0` on success or `-1` with `errno` set on error.
    ///
    /// # Safety
    /// `rgba` must point to at least `w * h * 4` readable bytes.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn rustic_ui_present_rgba(
        win_id: u64,
        rgba: *const u8,
        w: c_uint,
        h: c_uint,
        scale: c_uint,
    ) -> c_int {
        if rgba.is_null() {
            return ui::record_err(EFAULT);
        }
        let Some(len) = (w as usize)
            .checked_mul(h as usize)
            .and_then(|px| px.checked_mul(4))
        else {
            return ui::record_err(EINVAL);
        };
        if len == 0 || len > ui::MAX_SURFACE_RGBA_BYTES {
            return ui::record_err(EINVAL);
        }
        // SAFETY: Caller guarantees `rgba` points to `len` readable bytes.
        let slice = unsafe { core::slice::from_raw_parts(rgba, len) };
        match ui::with_guest_bus(|bus| ui::present_rgba(bus, win_id, w, h, scale, slice)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// Polls the next queued desktop event for `win_id`.
    /// Returns `0` (none), `1` (click), `2` (close), `3` (key), or `-1` on error.
    ///
    /// # Safety
    /// If `out_arg` is non-null and `arg_cap > 0`, `out_arg` must be writable for `arg_cap` bytes.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn rustic_ui_poll_event(
        win_id: u64,
        out_arg: *mut c_char,
        arg_cap: size_t,
    ) -> c_int {
        match ui::with_guest_bus(|bus| ui::poll_event(bus, win_id)) {
            Ok((code, arg)) => {
                // SAFETY: Caller guarantees `out_arg` is writable for `arg_cap` bytes if non-null.
                unsafe { ui::write_c_string_buf(out_arg, arg_cap, &arg) };
                code
            }
            Err(_) => -1,
        }
    }

    /// Closes `win_id` cleanly. Returns `0` on success or `-1` on error.
    #[unsafe(no_mangle)]
    pub extern "C" fn rustic_ui_close(win_id: u64) -> c_int {
        match ui::with_guest_bus(|bus| ui::close_window(bus, win_id)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// Yields the CPU for approximately `ticks` kernel timer ticks (~10 ms each).
    #[unsafe(no_mangle)]
    pub extern "C" fn rustic_sleep_ticks(ticks: u64) {
        ui::sleep_ticks_now(ticks);
    }

    /// Writes `len` bytes to absolute `path` via scoped `RBus` `vfs.write`.
    ///
    /// # Safety
    /// `path` must be a valid NUL-terminated UTF-8 string and `data` readable for `len` bytes.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn rustic_vfs_write(
        path: *const c_char,
        data: *const c_void,
        len: size_t,
    ) -> ssize_t {
        if path.is_null() || (data.is_null() && len != 0) {
            set_errno(EFAULT);
            return -1;
        }
        // SAFETY: Caller guarantees `path` is a valid NUL-terminated C string.
        let path_len = unsafe { rustic_strnlen(path, 256) };
        // SAFETY: `path` is readable for `path_len` bytes.
        let path_bytes = unsafe { core::slice::from_raw_parts(path.cast::<u8>(), path_len) };
        let Ok(path_str) = core::str::from_utf8(path_bytes) else {
            set_errno(EINVAL);
            return -1;
        };
        let bytes = if len == 0 {
            &[]
        } else {
            // SAFETY: Caller guarantees `data` is readable for `len` bytes.
            unsafe { core::slice::from_raw_parts(data.cast::<u8>(), len) }
        };
        match ui::with_guest_bus(|bus| ui::vfs_write(bus, path_str, bytes)) {
            Ok(written) => written as ssize_t,
            Err(_) => -1,
        }
    }

    /// Claims a QuickJS DOM worker job (`js.claim_job`) into caller buffer `out_buf`.
    /// Returns payload byte length (excluding trailing NUL) on success, or `-1` on error.
    ///
    /// # Safety
    /// `out_buf` must be writable for `cap` bytes.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn rustic_js_claim_job(
        job_id: u64,
        out_buf: *mut c_char,
        cap: size_t,
    ) -> ssize_t {
        if out_buf.is_null() || cap < 2 {
            set_errno(EINVAL);
            return -1;
        }
        match ui::with_guest_bus(|bus| ui::js_claim_job(bus, job_id)) {
            Ok(payload) => {
                if payload.len() >= cap {
                    set_errno(ENOMEM);
                    return -1;
                }
                // SAFETY: Caller guarantees `out_buf` is writable for `cap > payload.len()` bytes.
                unsafe { ui::write_c_string_buf(out_buf, cap, &payload) };
                payload.len() as ssize_t
            }
            Err(_) => -1,
        }
    }

    /// Completes a QuickJS DOM worker job (`js.complete_job`) with UTF-8 JSON `result_json`.
    /// Returns `0` on success or `-1` on error.
    ///
    /// # Safety
    /// `result_json` must be readable for `len` bytes.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn rustic_js_complete_job(
        job_id: u64,
        result_json: *const c_char,
        len: size_t,
    ) -> c_int {
        if result_json.is_null() || len == 0 || len > 49_152 {
            return ui::record_err(EINVAL);
        }
        // SAFETY: Caller guarantees `result_json` is readable for `len` bytes.
        let bytes = unsafe { core::slice::from_raw_parts(result_json.cast::<u8>(), len) };
        let Ok(text) = core::str::from_utf8(bytes) else {
            return ui::record_err(EINVAL);
        };
        match ui::with_guest_bus(|bus| ui::js_complete_job(bus, job_id, text)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// C-ABI descriptor matching `struct rustic_ui_button` in `rustic_libc.h`.
    #[repr(C)]
    pub struct CUiButton {
        pub id: c_uint,
        pub x: c_uint,
        pub y: c_uint,
        pub w: c_uint,
        pub h: c_uint,
        pub name: *const c_char,
        pub text: *const c_char,
    }

    /// Registers interactive semantic buttons on `win_id` while preserving RGBA surface blits.
    ///
    /// # Safety
    /// `title` (if non-null) and each button's `name`/`text` must be valid NUL-terminated C strings,
    /// and `buttons` must be readable for `count` elements.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn rustic_ui_set_buttons(
        win_id: u64,
        title: *const c_char,
        client_w: c_uint,
        client_h: c_uint,
        buttons: *const CUiButton,
        count: size_t,
    ) -> c_int {
        if count > ui::MAX_UI_BUTTONS || (count > 0 && buttons.is_null()) {
            return ui::record_err(EINVAL);
        }
        let title_str = if title.is_null() {
            "RusticOS C11 App"
        } else {
            // SAFETY: Caller guarantees `title` is a valid NUL-terminated C string.
            let len = unsafe { rustic_strnlen(title, 128) };
            // SAFETY: `title` is readable for `len` bytes.
            let bytes = unsafe { core::slice::from_raw_parts(title.cast::<u8>(), len) };
            core::str::from_utf8(bytes).unwrap_or("RusticOS C11 App")
        };
        let mut list = alloc::vec::Vec::with_capacity(count);
        for i in 0..count {
            // SAFETY: `i < count` and `buttons` is valid for `count` readable elements.
            let b = unsafe { &*buttons.add(i) };
            let name = if b.name.is_null() {
                alloc::string::String::from("btn")
            } else {
                // SAFETY: Caller guarantees `b.name` is a valid NUL-terminated C string.
                let l = unsafe { rustic_strnlen(b.name, 64) };
                // SAFETY: `b.name` is readable for `l` bytes.
                let s = unsafe { core::slice::from_raw_parts(b.name.cast::<u8>(), l) };
                alloc::string::String::from(core::str::from_utf8(s).unwrap_or("btn"))
            };
            let text = if b.text.is_null() {
                alloc::string::String::new()
            } else {
                // SAFETY: Caller guarantees `b.text` is a valid NUL-terminated C string.
                let l = unsafe { rustic_strnlen(b.text, 64) };
                // SAFETY: `b.text` is readable for `l` bytes.
                let s = unsafe { core::slice::from_raw_parts(b.text.cast::<u8>(), l) };
                alloc::string::String::from(core::str::from_utf8(s).unwrap_or(""))
            };
            list.push(ui::UiButton {
                id: b.id,
                x: b.x,
                y: b.y,
                w: b.w,
                h: b.h,
                name,
                text,
            });
        }
        match ui::with_guest_bus(|bus| {
            ui::set_buttons(bus, win_id, title_str, client_w, client_h, &list)
        }) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// Polls the next queued desktop event for `win_id`, also writing clicked `node_id`.
    ///
    /// # Safety
    /// `out_node_id` (if non-null) must be writable; `out_arg` (if non-null) must be writable for `arg_cap` bytes.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn rustic_ui_poll_event_ex(
        win_id: u64,
        out_node_id: *mut c_uint,
        out_arg: *mut c_char,
        arg_cap: size_t,
    ) -> c_int {
        match ui::with_guest_bus(|bus| ui::poll_event_ex(bus, win_id)) {
            Ok((code, node_id, arg)) => {
                if !out_node_id.is_null() {
                    // SAFETY: Caller guarantees `out_node_id` is valid for writes.
                    unsafe { *out_node_id = node_id };
                }
                // SAFETY: Caller guarantees `out_arg` is writable for `arg_cap` bytes if non-null.
                unsafe { ui::write_c_string_buf(out_arg, arg_cap, &arg) };
                code
            }
            Err(_) => -1,
        }
    }

    /// Plays a synthesized PCM audio tone (`60..=8000 Hz`, `10..=2000 ms`) via `RBus` `audio.tone`.
    #[unsafe(no_mangle)]
    pub extern "C" fn rustic_audio_tone(freq_hz: c_uint, duration_ms: c_uint) -> c_int {
        match ui::with_guest_bus(|bus| posix::audio_tone(bus, freq_hz, duration_ms)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// Streams 48 kHz 16-bit stereo `S16_LE` PCM bytes on mixer channel `0` and flushes to hardware.
    ///
    /// Returns the number of stereo frames written (`>= 0`) or `-1` on error.
    ///
    /// # Safety
    /// `pcm_ptr` must be valid for reads of `byte_len` bytes when `byte_len > 0`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn rustic_audio_pcm_write(pcm_ptr: *const u8, byte_len: usize) -> c_int {
        // SAFETY: Forwarded directly to `rustic_audio_pcm_write_ch` under the same contract.
        unsafe { rustic_audio_pcm_write_ch(0, pcm_ptr, byte_len, 1) }
    }

    /// Streams 48 kHz 16-bit stereo `S16_LE` PCM bytes onto mixer `channel` (`0..=3`).
    /// When `flush != 0`, mixes all active channels simultaneously and streams over shared VMO.
    ///
    /// Returns the number of stereo frames written (`>= 0`) or `-1` on error.
    ///
    /// # Safety
    /// `pcm_ptr` must be valid for reads of `byte_len` bytes when `byte_len > 0`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn rustic_audio_pcm_write_ch(
        channel: c_uint,
        pcm_ptr: *const u8,
        byte_len: usize,
        flush: c_int,
    ) -> c_int {
        if pcm_ptr.is_null() || byte_len == 0 || !byte_len.is_multiple_of(4) {
            return -1;
        }
        // SAFETY: Caller guarantees `pcm_ptr` is valid for `byte_len` readable bytes.
        let bytes = unsafe { core::slice::from_raw_parts(pcm_ptr, byte_len) };
        match ui::with_guest_bus(|bus| posix::audio_pcm_write(bus, channel, bytes, flush != 0)) {
            Ok(frames) => frames.min(c_int::MAX as usize) as c_int,
            Err(_) => -1,
        }
    }

    // Opaque token arrays whose addresses uniquely identify open `FILE*`, stdio, and `DIR*` slots.
    static STDIO_TOKENS: [u8; 3] = [0u8, 1u8, 2u8];
    static FILE_TOKENS: [u8; MAX_POSIX_FDS] = [0u8; MAX_POSIX_FDS];
    static DIR_TOKENS: [u8; MAX_POSIX_DIRS] = [0u8; MAX_POSIX_DIRS];

    #[unsafe(no_mangle)]
    pub static mut stdin: *mut c_void = (&raw const STDIO_TOKENS[0]).cast_mut().cast();
    #[unsafe(no_mangle)]
    pub static mut stdout: *mut c_void = (&raw const STDIO_TOKENS[1]).cast_mut().cast();
    #[unsafe(no_mangle)]
    pub static mut stderr: *mut c_void = (&raw const STDIO_TOKENS[2]).cast_mut().cast();

    /// Standard POSIX `__errno_location()` backing `#define errno (*__errno_location())`.
    #[unsafe(no_mangle)]
    pub extern "C" fn __errno_location() -> *mut c_int {
        LAST_ERRNO.as_ptr()
    }

    pub(crate) fn stdio_fd_from_stream(ptr: *mut c_void) -> Option<c_int> {
        let base = (&raw const STDIO_TOKENS[0]) as usize;
        let addr = ptr as usize;
        if addr >= base && addr < base + 3 {
            Some((addr - base) as c_int)
        } else {
            None
        }
    }

    fn stream_ptr_from_slot(slot: usize) -> *mut c_void {
        if slot >= MAX_POSIX_FDS {
            return core::ptr::null_mut();
        }
        (&raw const FILE_TOKENS[slot]).cast_mut().cast::<c_void>()
    }

    pub(crate) fn slot_from_stream(ptr: *mut c_void) -> Option<usize> {
        slot_from_stream_ptr(ptr)
    }

    fn slot_from_stream_ptr(ptr: *mut c_void) -> Option<usize> {
        let base = (&raw const FILE_TOKENS[0]) as usize;
        let addr = ptr as usize;
        if addr < base || addr >= base + MAX_POSIX_FDS {
            return None;
        }
        Some(addr - base)
    }

    fn dir_ptr_from_slot(slot: usize) -> *mut c_void {
        if slot >= MAX_POSIX_DIRS {
            return core::ptr::null_mut();
        }
        (&raw const DIR_TOKENS[slot]).cast_mut().cast::<c_void>()
    }

    fn slot_from_dir_ptr(ptr: *mut c_void) -> Option<usize> {
        let base = (&raw const DIR_TOKENS[0]) as usize;
        let addr = ptr as usize;
        if addr < base || addr >= base + MAX_POSIX_DIRS {
            return None;
        }
        Some(addr - base)
    }

    unsafe fn c_str_bounded<'a>(ptr: *const c_char, max: usize) -> Option<&'a str> {
        if ptr.is_null() {
            return None;
        }
        // SAFETY: Caller guarantees `ptr` is a valid NUL-terminated C string.
        let len = unsafe { rustic_strnlen(ptr, max) };
        // SAFETY: `ptr` is readable for `len` bytes.
        let bytes = unsafe { core::slice::from_raw_parts(ptr.cast::<u8>(), len) };
        core::str::from_utf8(bytes).ok()
    }

    /// POSIX `open(path, flags)` backed by scoped `RBus` VFS.
    ///
    /// # Safety
    /// `path` must be a valid NUL-terminated UTF-8 C string.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn open(path: *const c_char, flags: c_int) -> c_int {
        // SAFETY: Caller guarantees `path` is a valid NUL-terminated C string.
        let Some(path_str) = (unsafe { c_str_bounded(path, 256) }) else {
            return ui::record_err(EFAULT);
        };
        ui::with_guest_posix(|bus, st| st.open(bus, path_str, flags)).unwrap_or(-1)
    }

    /// POSIX `read(fd, buf, count)` backed by scoped `RBus` VFS.
    ///
    /// # Safety
    /// `buf` must be writable for `count` bytes.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn read(fd: c_int, buf: *mut c_void, count: size_t) -> ssize_t {
        if buf.is_null() && count != 0 {
            set_errno(EFAULT);
            return -1;
        }
        let out = if count == 0 {
            &mut []
        } else {
            // SAFETY: Caller guarantees `buf` is writable for `count` bytes.
            unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), count) }
        };
        match ui::with_guest_posix(|_bus, st| st.read(fd, out)) {
            Ok(n) => n as ssize_t,
            Err(_) => -1,
        }
    }

    /// POSIX `write(fd, buf, count)` (`fd 1|2` -> console, `fd >= 3` -> scoped `RBus` VFS).
    ///
    /// # Safety
    /// `buf` must be readable for `count` bytes.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn write(fd: c_int, buf: *const c_void, count: size_t) -> ssize_t {
        if buf.is_null() && count != 0 {
            set_errno(EFAULT);
            return -1;
        }
        let src = if count == 0 {
            &[]
        } else {
            // SAFETY: Caller guarantees `buf` is readable for `count` bytes.
            unsafe { core::slice::from_raw_parts(buf.cast::<u8>(), count) }
        };
        if fd == 1 || fd == 2 {
            if src.is_empty() {
                return 0;
            }
            return match rustic_sdk::runtime::console_write(src) {
                Ok(()) => count as ssize_t,
                Err(_) => {
                    set_errno(EACCES);
                    -1
                }
            };
        }
        match ui::with_guest_posix(|_bus, st| st.write(fd, src)) {
            Ok(n) => n as ssize_t,
            Err(_) => -1,
        }
    }

    /// POSIX `lseek(fd, offset, whence)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn lseek(fd: c_int, offset: off_t, whence: c_int) -> off_t {
        ui::with_guest_posix(|_bus, st| st.lseek(fd, offset, whence)).unwrap_or(-1)
    }

    /// POSIX `close(fd)` flushing pending writes via `RBus` `vfs.write`.
    #[unsafe(no_mangle)]
    pub extern "C" fn close(fd: c_int) -> c_int {
        match ui::with_guest_posix(|bus, st| st.close(bus, fd)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// C11 `fopen(path, mode)` backed by scoped `RBus` VFS.
    ///
    /// # Safety
    /// `path` and `mode` must be valid NUL-terminated C strings.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn fopen(path: *const c_char, mode: *const c_char) -> *mut c_void {
        // SAFETY: Caller guarantees `path` and `mode` are valid NUL-terminated C strings.
        let Some(path_str) = (unsafe { c_str_bounded(path, 256) }) else {
            set_errno(EFAULT);
            return core::ptr::null_mut();
        };
        // SAFETY: Caller guarantees `mode` is a valid NUL-terminated C string.
        let Some(mode_str) = (unsafe { c_str_bounded(mode, 16) }) else {
            set_errno(EINVAL);
            return core::ptr::null_mut();
        };
        match ui::with_guest_posix(|bus, st| st.fopen(bus, path_str, mode_str)) {
            Ok(slot) => stream_ptr_from_slot(slot),
            Err(_) => core::ptr::null_mut(),
        }
    }

    /// C11 `fread(ptr, size, nmemb, stream)`.
    ///
    /// # Safety
    /// `ptr` must be writable for `size * nmemb` bytes and `stream` must come from `fopen`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn fread(
        ptr: *mut c_void,
        size: size_t,
        nmemb: size_t,
        stream: *mut c_void,
    ) -> size_t {
        if stdio_fd_from_stream(stream).is_some() {
            return 0;
        }
        let Some(slot) = slot_from_stream_ptr(stream) else {
            set_errno(EBADF);
            return 0;
        };
        let Some(total) = size.checked_mul(nmemb) else {
            set_errno(EINVAL);
            return 0;
        };
        if total == 0 {
            return 0;
        }
        if ptr.is_null() {
            set_errno(EFAULT);
            return 0;
        }
        // SAFETY: Caller guarantees `ptr` is writable for `total` bytes.
        let out = unsafe { core::slice::from_raw_parts_mut(ptr.cast::<u8>(), total) };
        ui::with_guest_posix(|_bus, st| Ok(st.fread(slot, size, nmemb, out))).unwrap_or(0)
    }

    /// C11 `fwrite(ptr, size, nmemb, stream)`.
    ///
    /// # Safety
    /// `ptr` must be readable for `size * nmemb` bytes and `stream` must come from `fopen`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn fwrite(
        ptr: *const c_void,
        size: size_t,
        nmemb: size_t,
        stream: *mut c_void,
    ) -> size_t {
        let Some(total) = size.checked_mul(nmemb) else {
            set_errno(EINVAL);
            return 0;
        };
        if total == 0 {
            return 0;
        }
        if ptr.is_null() {
            set_errno(EFAULT);
            return 0;
        }
        // SAFETY: Caller guarantees `ptr` is readable for `total` bytes.
        let src = unsafe { core::slice::from_raw_parts(ptr.cast::<u8>(), total) };
        if let Some(fd) = stdio_fd_from_stream(stream) {
            if fd == 1 || fd == 2 {
                return match rustic_sdk::runtime::console_write(src) {
                    Ok(()) => nmemb,
                    Err(_) => 0,
                };
            }
            return 0;
        }
        let Some(slot) = slot_from_stream_ptr(stream) else {
            set_errno(EBADF);
            return 0;
        };
        ui::with_guest_posix(|_bus, st| Ok(st.fwrite(slot, size, nmemb, src))).unwrap_or(0)
    }

    /// C11 `fseek(stream, offset, whence)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn fseek(stream: *mut c_void, offset: c_long, whence: c_int) -> c_int {
        let Some(slot) = slot_from_stream_ptr(stream) else {
            return ui::record_err(EBADF);
        };
        match ui::with_guest_posix(|_bus, st| st.fseek(slot, offset, whence)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// C11 `ftell(stream)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn ftell(stream: *mut c_void) -> c_long {
        let Some(slot) = slot_from_stream_ptr(stream) else {
            set_errno(EBADF);
            return -1;
        };
        ui::with_guest_posix(|_bus, st| st.ftell(slot)).unwrap_or(-1)
    }

    /// C11 `feof(stream)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn feof(stream: *mut c_void) -> c_int {
        let Some(slot) = slot_from_stream_ptr(stream) else {
            return 0;
        };
        ui::with_guest_posix(|_bus, st| Ok(st.feof(slot))).unwrap_or(0)
    }

    /// C11 `fflush(stream)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn fflush(stream: *mut c_void) -> c_int {
        if stream.is_null() {
            ui::flush_all_guest_posix();
            return 0;
        }
        if stdio_fd_from_stream(stream).is_some() {
            return 0;
        }
        let Some(slot) = slot_from_stream_ptr(stream) else {
            return ui::record_err(EBADF);
        };
        match ui::with_guest_posix(|bus, st| st.fflush(bus, slot)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// C11 `fclose(stream)` flushing pending writes via `RBus` `vfs.write`.
    #[unsafe(no_mangle)]
    pub extern "C" fn fclose(stream: *mut c_void) -> c_int {
        if stdio_fd_from_stream(stream).is_some() {
            return 0;
        }
        let Some(slot) = slot_from_stream_ptr(stream) else {
            return ui::record_err(EBADF);
        };
        match ui::with_guest_posix(|bus, st| st.fclose(bus, slot)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// POSIX `opendir(path)` backed by scoped `RBus` `vfs.list`.
    ///
    /// # Safety
    /// `path` must be a valid NUL-terminated UTF-8 C string.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn opendir(path: *const c_char) -> *mut c_void {
        // SAFETY: Caller guarantees `path` is a valid NUL-terminated C string.
        let Some(path_str) = (unsafe { c_str_bounded(path, 256) }) else {
            set_errno(EFAULT);
            return core::ptr::null_mut();
        };
        match ui::with_guest_posix(|bus, st| st.opendir(bus, path_str)) {
            Ok(slot) => dir_ptr_from_slot(slot),
            Err(_) => core::ptr::null_mut(),
        }
    }

    /// POSIX `readdir(dir)` returning the next `RusticDirent` or null at end-of-directory.
    #[unsafe(no_mangle)]
    pub extern "C" fn readdir(dir: *mut c_void) -> *const RusticDirent {
        let Some(slot) = slot_from_dir_ptr(dir) else {
            set_errno(EBADF);
            return core::ptr::null();
        };
        ui::with_guest_posix(|_bus, st| {
            Ok(match st.readdir(slot).copied() {
                Some(ent) => ui::store_dirent_slot(slot, ent),
                None => core::ptr::null(),
            })
        })
        .unwrap_or(core::ptr::null())
    }

    /// POSIX `closedir(dir)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn closedir(dir: *mut c_void) -> c_int {
        let Some(slot) = slot_from_dir_ptr(dir) else {
            return ui::record_err(EBADF);
        };
        match ui::with_guest_posix(|_bus, st| st.closedir(slot)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// POSIX `dlopen(filename, flags)` loading an `ET_DYN` shared object under strict `W^X`.
    ///
    /// # Safety
    /// If non-null, `filename` must point to a valid NUL-terminated UTF-8 C string.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void {
        // SAFETY: Caller guarantees `filename` is null or a valid NUL-terminated C string.
        let Some(path) = (unsafe { c_str_bounded(filename, 256) }) else {
            return core::ptr::null_mut();
        };
        rustic_dlopen(path, flags)
    }

    /// POSIX `dlsym(handle, symbol)` resolving an exported symbol from `handle`.
    ///
    /// # Safety
    /// `symbol` must point to a valid NUL-terminated UTF-8 C string.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void {
        // SAFETY: Caller guarantees `symbol` is a valid NUL-terminated C string.
        let Some(name) = (unsafe { c_str_bounded(symbol, 256) }) else {
            return core::ptr::null_mut();
        };
        rustic_dlsym(handle, name)
    }

    /// POSIX `dlclose(handle)` releasing and unmapping a loaded shared object.
    ///
    /// # Safety
    /// Caller must ensure no live references or code pointers into `handle` remain.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn dlclose(handle: *mut c_void) -> c_int {
        rustic_dlclose(handle)
    }

    /// POSIX `dlerror()` returning and clearing the latest dynamic-loader error string.
    ///
    /// # Safety
    /// Returned pointer is null or a static NUL-terminated ASCII C string.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn dlerror() -> *const c_char {
        rustic_dlerror()
    }
}

#[cfg(all(feature = "c-crt", target_arch = "x86_64", target_os = "none"))]
mod c_crt {
    use alloc::string::String;
    use alloc::vec::Vec;

    use super::{c_char, c_int};
    use rustic_sdk::vmo::Vmo;

    unsafe extern "C" {
        fn main(argc: c_int, argv: *const *const c_char) -> c_int;
    }

    rustic_sdk::entry!(run_c_main);

    fn run_c_main(rbus_ep: u64, arg_vmo_handle: u64, arg_len: u64) -> u64 {
        crate::ui::init_bootstrap_rbus_ep(rbus_ep);

        let mut raw_args = String::new();
        if arg_vmo_handle != 0 && arg_len > 0 {
            let vmo = Vmo::from_handle(arg_vmo_handle);
            if let Ok(mapping) = vmo.map(false) {
                let len = (arg_len as usize).min(mapping.as_slice().len());
                if let Ok(s) = core::str::from_utf8(&mapping.as_slice()[..len]) {
                    raw_args.push_str(s.trim());
                }
                let _ = mapping.unmap();
            }
            let _ = vmo.close();
        }

        let tokens = crate::stdio_fmt::parse_cmdline_tokens(&raw_args);
        let mut owned: Vec<Vec<u8>> = Vec::with_capacity(tokens.len() + 1);
        if tokens.is_empty() {
            owned.push(b"rustic-app\0".to_vec());
        } else {
            for tok in tokens {
                let mut b = tok.into_bytes();
                b.push(0);
                owned.push(b);
            }
        }
        let mut argv: Vec<*const c_char> = owned.iter().map(|b| b.as_ptr().cast()).collect();
        let argc = argv.len() as c_int;
        argv.push(core::ptr::null());

        // SAFETY: Linked freestanding C11 object provides `int main(int, char**)` or `int main(void)`
        // (ABI-compatible on x86_64 SysV since `rdi`/`rsi` are caller-saved).
        let rc = unsafe { main(argc, argv.as_ptr()) };
        crate::ui::flush_all_guest_posix();
        rc as u64
    }

    #[panic_handler]
    fn c_crt_panic(_: &core::panic::PanicInfo<'_>) -> ! {
        rustic_sdk::process::exit(127)
    }
}
