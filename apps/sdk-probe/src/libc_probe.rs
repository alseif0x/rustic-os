// SPDX-License-Identifier: Apache-2.0
//! Live Ring-3 verification of `rustic-libc` (Servo Readiness Gate G3) inside `sdk-probe`.
//!
//! Exercises `malloc`/`calloc`/`realloc`/`free`, strict `W^X`-enforcing `mmap`/`mprotect`/`munmap`,
//! futex-backed `pthread_mutex_*`/`pthread_cond_*`, `clock_gettime`, and fail-closed `getrandom`
//! with zero leaked memory pages on exit.

use core::ptr;
use rustic_libc::{
    CLOCK_MONOTONIC, CLOCK_REALTIME, EACCES, EAGAIN, EBUSY, EntropyProvider, MAP_ANONYMOUS,
    MAP_PRIVATE, PROT_EXEC, PROT_READ, PROT_WRITE, PTHREAD_COND_INITIALIZER,
    PTHREAD_MUTEX_INITIALIZER, c_int, c_void, errno,
    mman::{active_mapping_count, is_map_failed},
    rustic_calloc, rustic_clock_gettime, rustic_free, rustic_getrandom, rustic_malloc, rustic_mmap,
    rustic_mprotect, rustic_munmap, rustic_pthread_cond_destroy, rustic_pthread_cond_init,
    rustic_pthread_cond_signal, rustic_pthread_mutex_destroy, rustic_pthread_mutex_init,
    rustic_pthread_mutex_lock, rustic_pthread_mutex_trylock, rustic_pthread_mutex_unlock,
    rustic_realloc, rustic_strlen, timespec,
};

struct NoRng;
impl EntropyProvider for NoRng {
    fn fill_random(&mut self, _out: &mut [u8]) -> Result<(), c_int> {
        Err(EAGAIN)
    }
}

pub(super) fn run() -> Result<(), u64> {
    // 1. malloc / calloc / realloc / free with 16-byte alignment and preserved prefix.
    let ptr = rustic_malloc(64);
    if ptr.is_null() || !(ptr as usize).is_multiple_of(16) {
        return Err(80);
    }
    // SAFETY: `ptr` points to 64 writable bytes freshly returned by `rustic_malloc`.
    unsafe {
        for i in 0..64usize {
            ptr.cast::<u8>().add(i).write((i as u8).wrapping_mul(3));
        }
        let grown = rustic_realloc(ptr, 256);
        if grown.is_null() || !(grown as usize).is_multiple_of(16) {
            rustic_free(ptr);
            return Err(81);
        }
        for i in 0..64usize {
            if grown.cast::<u8>().add(i).read() != (i as u8).wrapping_mul(3) {
                rustic_free(grown);
                return Err(82);
            }
        }
        rustic_free(grown);
    }

    let zeroed = rustic_calloc(32, 4);
    if zeroed.is_null() {
        return Err(83);
    }
    // SAFETY: `zeroed` points to 128 zeroed bytes from `rustic_calloc`.
    unsafe {
        for i in 0..128usize {
            if zeroed.cast::<u8>().add(i).read() != 0 {
                rustic_free(zeroed);
                return Err(84);
            }
        }
        rustic_free(zeroed);
    }

    // 2. Strict W^X-enforcing mmap / mprotect / munmap over kernel MEMORY_MAP/MEMORY_UNMAP.
    let wx = rustic_mmap(
        ptr::null_mut(),
        4096,
        PROT_READ | PROT_WRITE | PROT_EXEC,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    );
    if !is_map_failed(wx) || errno() != EACCES {
        return Err(85);
    }

    let page = rustic_mmap(
        ptr::null_mut(),
        4096,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    );
    if is_map_failed(page) || active_mapping_count() != 1 {
        return Err(86);
    }
    // SAFETY: `page` is an active 4096-byte writable mapping from `rustic_mmap`.
    unsafe {
        page.cast::<u8>().write(0x5a);
        page.cast::<u8>().add(4095).write(0xa5);
        if page.cast::<u8>().read() != 0x5a || page.cast::<u8>().add(4095).read() != 0xa5 {
            let _ = rustic_munmap(page, 4096);
            return Err(87);
        }
        if rustic_mprotect(page, 4096, PROT_READ | PROT_EXEC) != -1 || errno() != EACCES {
            let _ = rustic_munmap(page, 4096);
            return Err(88);
        }
        if rustic_mprotect(page, 4096, PROT_READ) != 0 {
            let _ = rustic_munmap(page, 4096);
            return Err(89);
        }
        if rustic_munmap(page, 4096) != 0 || active_mapping_count() != 0 {
            return Err(90);
        }
    }

    // 3. Futex-backed pthread_mutex & pthread_cond lifecycle.
    let mut mtx = PTHREAD_MUTEX_INITIALIZER;
    let mut cond = PTHREAD_COND_INITIALIZER;
    // SAFETY: `mtx` and `cond` are valid stack-allocated POSIX sync primitives.
    unsafe {
        if rustic_pthread_mutex_init(&raw mut mtx) != 0
            || rustic_pthread_mutex_lock(&raw mut mtx) != 0
            || rustic_pthread_mutex_trylock(&raw mut mtx) != EBUSY
            || rustic_pthread_mutex_destroy(&raw mut mtx) != EBUSY
            || rustic_pthread_mutex_unlock(&raw mut mtx) != 0
            || rustic_pthread_mutex_destroy(&raw mut mtx) != 0
            || rustic_pthread_cond_init(&raw mut cond) != 0
            || rustic_pthread_cond_signal(&raw mut cond) != 0
            || rustic_pthread_cond_destroy(&raw mut cond) != 0
        {
            return Err(91);
        }
    }

    // 4. clock_gettime (monotonic + RTC realtime), fail-closed getrandom, and strlen.
    let mut mono = timespec::default();
    let mut wall = timespec::default();
    let mut rng_buf = [0u8; 8];
    let sample = b"rustic-libc\0";
    // SAFETY: `mono`, `wall`, `rng_buf`, and `sample` are valid stack allocations.
    unsafe {
        if rustic_clock_gettime(CLOCK_MONOTONIC, &raw mut mono) != 0
            || mono.tv_nsec < 0
            || mono.tv_nsec >= 1_000_000_000
            || rustic_clock_gettime(CLOCK_REALTIME, &raw mut wall) != 0
            || wall.tv_sec < 1_735_689_600
        {
            return Err(92);
        }
        if rustic_getrandom::<NoRng>(None, rng_buf.as_mut_ptr().cast::<c_void>(), 8, 0) != -1
            || errno() != EAGAIN
        {
            return Err(93);
        }
        if rustic_strlen(sample.as_ptr().cast()) != 11 {
            return Err(94);
        }
    }

    Ok(())
}
