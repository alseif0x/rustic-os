// SPDX-License-Identifier: Apache-2.0
//! Futex-backed POSIX `pthread_mutex_*`, `pthread_cond_*`, and Ring-3 kernel-thread
//! `pthread_create` / `pthread_join` primitives.
//!
//! Uses a 3-state atomic futex protocol (`0 = unlocked`, `1 = locked`, `2 = contended`)
//! sleeping in RusticOS kernel `FUTEX_WAIT`/`FUTEX_WAKE` on guest targets and portable
//! spin-yield in host unit tests. `pthread_create` / `pthread_join` spawns real Ring-3
//! kernel threads via `rustic_sdk::thread::spawn` on guest targets and executes cleanly
//! on host unit tests with full return-value propagation and slot reclamation.

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
use alloc::boxed::Box;
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
use core::sync::atomic::AtomicU64;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use rustic_std::sync::Mutex;

use crate::{EAGAIN, EBUSY, EINVAL, c_int, c_void};

/// POSIX thread handle matching `typedef uint64_t pthread_t` in `pthread.h` and `rustic_libc.h`.
pub type pthread_t = u64;

/// Maximum concurrent unjoined `pthread_create` worker slots per process.
pub const MAX_PTHREADS: usize = 32;

const UNLOCKED: u32 = 0;
const LOCKED_UNCONTENDED: u32 = 1;
const LOCKED_CONTENDED: u32 = 2;

/// POSIX `pthread_mutex_t` representation (4-byte futex word).
#[repr(C)]
pub struct pthread_mutex_t {
    state: AtomicU32,
}

/// Static initializer mirroring `PTHREAD_MUTEX_INITIALIZER`.
#[allow(clippy::declare_interior_mutable_const)]
pub const PTHREAD_MUTEX_INITIALIZER: pthread_mutex_t = pthread_mutex_t {
    state: AtomicU32::new(UNLOCKED),
};

/// POSIX `pthread_cond_t` representation (4-byte monotonic wake sequence word).
#[repr(C)]
pub struct pthread_cond_t {
    seq: AtomicU32,
}

/// Static initializer mirroring `PTHREAD_COND_INITIALIZER`.
#[allow(clippy::declare_interior_mutable_const)]
pub const PTHREAD_COND_INITIALIZER: pthread_cond_t = pthread_cond_t {
    seq: AtomicU32::new(0),
};

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn futex_wait(word: &AtomicU32, expected: u32) {
    let _ = rustic_sdk::thread::futex_wait(word, expected, 0);
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
fn futex_wait(word: &AtomicU32, expected: u32) {
    if word.load(Ordering::Acquire) == expected {
        core::hint::spin_loop();
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn futex_wake(word: &AtomicU32, count: u32) {
    let _ = rustic_sdk::thread::futex_wake(word, count);
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
fn futex_wake(_word: &AtomicU32, _count: u32) {}

/// Initializes a `pthread_mutex_t` to the unlocked state.
///
/// # Safety
/// `mutex` must point to valid writable `pthread_mutex_t` memory.
pub unsafe fn rustic_pthread_mutex_init(mutex: *mut pthread_mutex_t) -> c_int {
    if mutex.is_null() {
        return EINVAL;
    }
    // SAFETY: Caller guarantees `mutex` points to writable `pthread_mutex_t` storage.
    unsafe {
        (*mutex).state.store(UNLOCKED, Ordering::Release);
    }
    0
}

/// Destroys an unlocked `pthread_mutex_t` (returns `EBUSY` if currently held).
///
/// # Safety
/// `mutex` must point to a valid initialized `pthread_mutex_t`.
pub unsafe fn rustic_pthread_mutex_destroy(mutex: *mut pthread_mutex_t) -> c_int {
    if mutex.is_null() {
        return EINVAL;
    }
    // SAFETY: Caller guarantees `mutex` is a valid initialized `pthread_mutex_t`.
    let state = unsafe { (*mutex).state.load(Ordering::Acquire) };
    if state != UNLOCKED {
        return EBUSY;
    }
    0
}

/// Attempts a non-blocking lock of `mutex`, returning `0` on success or `EBUSY`.
///
/// # Safety
/// `mutex` must point to a valid initialized `pthread_mutex_t`.
pub unsafe fn rustic_pthread_mutex_trylock(mutex: *mut pthread_mutex_t) -> c_int {
    if mutex.is_null() {
        return EINVAL;
    }
    // SAFETY: Caller guarantees `mutex` is a valid initialized `pthread_mutex_t`.
    let state = unsafe { &(*mutex).state };
    if state
        .compare_exchange(
            UNLOCKED,
            LOCKED_UNCONTENDED,
            Ordering::Acquire,
            Ordering::Relaxed,
        )
        .is_ok()
    {
        0
    } else {
        EBUSY
    }
}

/// Acquires `mutex`, blocking in the kernel futex wait queue under contention.
///
/// # Safety
/// `mutex` must point to a valid initialized `pthread_mutex_t`.
pub unsafe fn rustic_pthread_mutex_lock(mutex: *mut pthread_mutex_t) -> c_int {
    if mutex.is_null() {
        return EINVAL;
    }
    // SAFETY: Caller guarantees `mutex` is a valid initialized `pthread_mutex_t`.
    let state = unsafe { &(*mutex).state };
    if state
        .compare_exchange(
            UNLOCKED,
            LOCKED_UNCONTENDED,
            Ordering::Acquire,
            Ordering::Relaxed,
        )
        .is_ok()
    {
        return 0;
    }
    loop {
        if state.swap(LOCKED_CONTENDED, Ordering::Acquire) == UNLOCKED {
            return 0;
        }
        futex_wait(state, LOCKED_CONTENDED);
    }
}

/// Releases `mutex` and wakes one sleeping waiter if contended.
///
/// # Safety
/// `mutex` must point to a valid `pthread_mutex_t` currently held by the caller.
pub unsafe fn rustic_pthread_mutex_unlock(mutex: *mut pthread_mutex_t) -> c_int {
    if mutex.is_null() {
        return EINVAL;
    }
    // SAFETY: Caller guarantees `mutex` is a valid locked `pthread_mutex_t`.
    let state = unsafe { &(*mutex).state };
    if state.swap(UNLOCKED, Ordering::Release) == LOCKED_CONTENDED {
        futex_wake(state, 1);
    }
    0
}

/// Initializes a `pthread_cond_t`.
///
/// # Safety
/// `cond` must point to valid writable `pthread_cond_t` memory.
pub unsafe fn rustic_pthread_cond_init(cond: *mut pthread_cond_t) -> c_int {
    if cond.is_null() {
        return EINVAL;
    }
    // SAFETY: Caller guarantees `cond` points to writable `pthread_cond_t` storage.
    unsafe {
        (*cond).seq.store(0, Ordering::Release);
    }
    0
}

/// Destroys a `pthread_cond_t`.
///
/// # Safety
/// `cond` must point to a valid initialized `pthread_cond_t` with no active waiters.
pub unsafe fn rustic_pthread_cond_destroy(cond: *mut pthread_cond_t) -> c_int {
    if cond.is_null() {
        return EINVAL;
    }
    0
}

/// Atomically releases `mutex`, sleeps on `cond`, and re-acquires `mutex` before returning.
///
/// # Safety
/// `cond` and `mutex` must be valid initialized pointers and `mutex` must be locked by caller.
pub unsafe fn rustic_pthread_cond_wait(
    cond: *mut pthread_cond_t,
    mutex: *mut pthread_mutex_t,
) -> c_int {
    if cond.is_null() || mutex.is_null() {
        return EINVAL;
    }
    // SAFETY: Caller guarantees `cond` and `mutex` are valid initialized objects.
    let seq = unsafe { &(*cond).seq };
    let observed = seq.load(Ordering::Acquire);
    // SAFETY: Caller holds `mutex`; release before sleeping, re-acquire on wakeup.
    unsafe {
        rustic_pthread_mutex_unlock(mutex);
        futex_wait(seq, observed);
        rustic_pthread_mutex_lock(mutex)
    }
}

/// Wakes one thread waiting on `cond`.
///
/// # Safety
/// `cond` must point to a valid initialized `pthread_cond_t`.
pub unsafe fn rustic_pthread_cond_signal(cond: *mut pthread_cond_t) -> c_int {
    if cond.is_null() {
        return EINVAL;
    }
    // SAFETY: Caller guarantees `cond` is a valid initialized `pthread_cond_t`.
    let seq = unsafe { &(*cond).seq };
    seq.fetch_add(1, Ordering::Release);
    futex_wake(seq, 1);
    0
}

/// Wakes all threads waiting on `cond`.
///
/// # Safety
/// `cond` must point to a valid initialized `pthread_cond_t`.
pub unsafe fn rustic_pthread_cond_broadcast(cond: *mut pthread_cond_t) -> c_int {
    if cond.is_null() {
        return EINVAL;
    }
    // SAFETY: Caller guarantees `cond` is a valid initialized `pthread_cond_t`.
    let seq = unsafe { &(*cond).seq };
    seq.fetch_add(1, Ordering::Release);
    futex_wake(seq, u32::MAX);
    0
}

struct PthreadSlot {
    in_use: bool,
    joined: bool,
    tid: u64,
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    handle: Option<rustic_sdk::thread::JoinHandle>,
}

impl PthreadSlot {
    const fn empty() -> Self {
        Self {
            in_use: false,
            joined: false,
            tid: 0,
            #[cfg(all(target_arch = "x86_64", target_os = "none"))]
            handle: None,
        }
    }
}

struct PthreadResult {
    done: AtomicBool,
    result: AtomicUsize,
}

impl PthreadResult {
    const fn new() -> Self {
        Self {
            done: AtomicBool::new(false),
            result: AtomicUsize::new(0),
        }
    }
}

static PTHREAD_TABLE: Mutex<[PthreadSlot; MAX_PTHREADS]> =
    Mutex::new([const { PthreadSlot::empty() }; MAX_PTHREADS]);
static PTHREAD_RESULTS: [PthreadResult; MAX_PTHREADS] =
    [const { PthreadResult::new() }; MAX_PTHREADS];

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
static NEXT_HOST_TID: AtomicU64 = AtomicU64::new(2);

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
struct StartPayload {
    slot_idx: usize,
    start_routine: extern "C" fn(*mut c_void) -> *mut c_void,
    arg: usize,
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
extern "C" fn pthread_trampoline(raw: u64) -> ! {
    // SAFETY: `raw` was produced by `Box::into_raw` in `rustic_pthread_create`
    // and ownership is uniquely transferred to this spawned Ring-3 worker thread.
    let payload = unsafe { Box::from_raw(raw as usize as *mut StartPayload) };
    let StartPayload {
        slot_idx,
        start_routine,
        arg,
    } = *payload;
    drop(payload);
    let ret = start_routine(arg as *mut c_void);
    PTHREAD_RESULTS[slot_idx]
        .result
        .store(ret as usize, Ordering::Release);
    PTHREAD_RESULTS[slot_idx]
        .done
        .store(true, Ordering::Release);
    rustic_sdk::thread::exit(0)
}

/// Spawns a new thread executing `start_routine(arg)` and writes its `pthread_t` to `*thread`.
///
/// On RusticOS guest targets (`x86_64-unknown-none`), spawns a genuine Ring-3 kernel thread
/// via `rustic_sdk::thread::spawn`. On host unit tests, runs `start_routine(arg)` cleanly and
/// records its return pointer for [`rustic_pthread_join`].
///
/// # Safety
/// `thread` must point to valid writable `pthread_t` storage, and `start_routine(arg)` must
/// be safe to invoke with `arg`.
pub unsafe fn rustic_pthread_create(
    thread: *mut pthread_t,
    _attr: *const c_void,
    start_routine: extern "C" fn(*mut c_void) -> *mut c_void,
    arg: *mut c_void,
) -> c_int {
    if thread.is_null() {
        return EINVAL;
    }

    let slot_idx = {
        let mut table = PTHREAD_TABLE.lock();
        let Some(idx) = table.iter().position(|slot| !slot.in_use) else {
            return EAGAIN;
        };
        table[idx].in_use = true;
        table[idx].joined = false;
        table[idx].tid = 0;
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            table[idx].handle = None;
        }
        PTHREAD_RESULTS[idx].done.store(false, Ordering::Release);
        PTHREAD_RESULTS[idx].result.store(0, Ordering::Release);
        idx
    };

    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        let payload = Box::new(StartPayload {
            slot_idx,
            start_routine,
            arg: arg as usize,
        });
        let raw_payload = Box::into_raw(payload) as usize as u64;
        match rustic_sdk::thread::spawn(pthread_trampoline, raw_payload, 0) {
            Ok(handle) => {
                let tid = handle.tid();
                {
                    let mut table = PTHREAD_TABLE.lock();
                    table[slot_idx].tid = tid;
                    table[slot_idx].handle = Some(handle);
                }
                // SAFETY: Caller guarantees `thread` points to writable `pthread_t` storage.
                unsafe {
                    *thread = tid;
                }
                0
            }
            Err(_) => {
                // SAFETY: `spawn` failed so no worker thread received `raw_payload`.
                let _ = unsafe { Box::from_raw(raw_payload as usize as *mut StartPayload) };
                let mut table = PTHREAD_TABLE.lock();
                table[slot_idx] = PthreadSlot::empty();
                EAGAIN
            }
        }
    }

    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        let ret = start_routine(arg);
        PTHREAD_RESULTS[slot_idx]
            .result
            .store(ret as usize, Ordering::Release);
        PTHREAD_RESULTS[slot_idx]
            .done
            .store(true, Ordering::Release);
        let tid = NEXT_HOST_TID.fetch_add(1, Ordering::Relaxed);
        {
            let mut table = PTHREAD_TABLE.lock();
            table[slot_idx].tid = tid;
        }
        // SAFETY: Caller guarantees `thread` points to writable `pthread_t` storage.
        unsafe {
            *thread = tid;
        }
        0
    }
}

/// Waits for `thread` to exit, writes its return pointer into `*retval` (if non-null),
/// and reclaims its slot (and kernel thread stack on guest targets).
///
/// Rejects invalid IDs (`0` or unknown) and duplicate/concurrent joins with `EINVAL`.
///
/// # Safety
/// If `retval` is non-null, it must point to valid writable `*mut c_void` storage.
pub unsafe fn rustic_pthread_join(thread: pthread_t, retval: *mut *mut c_void) -> c_int {
    if thread == 0 {
        return EINVAL;
    }

    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    let (slot_idx, handle) = {
        let mut table = PTHREAD_TABLE.lock();
        let Some(idx) = table
            .iter()
            .position(|slot| slot.in_use && slot.tid == thread)
        else {
            return EINVAL;
        };
        if table[idx].joined {
            return EINVAL;
        }
        table[idx].joined = true;
        (idx, table[idx].handle.take())
    };

    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    let slot_idx = {
        let mut table = PTHREAD_TABLE.lock();
        let Some(idx) = table
            .iter()
            .position(|slot| slot.in_use && slot.tid == thread)
        else {
            return EINVAL;
        };
        if table[idx].joined {
            return EINVAL;
        }
        table[idx].joined = true;
        idx
    };

    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    if let Some(handle) = handle
        && handle.join().is_err()
    {
        let mut table = PTHREAD_TABLE.lock();
        table[slot_idx] = PthreadSlot::empty();
        return EINVAL;
    }

    let _ = PTHREAD_RESULTS[slot_idx].done.load(Ordering::Acquire);
    let ret = PTHREAD_RESULTS[slot_idx].result.load(Ordering::Acquire) as *mut c_void;
    {
        let mut table = PTHREAD_TABLE.lock();
        table[slot_idx] = PthreadSlot::empty();
    }
    if !retval.is_null() {
        // SAFETY: Caller guarantees `retval` points to writable `*mut c_void` storage.
        unsafe {
            *retval = ret;
        }
    }
    0
}

/// Returns the number of currently active unjoined pthread slots (for zero-leak tests).
pub fn active_pthread_count() -> usize {
    PTHREAD_TABLE
        .lock()
        .iter()
        .filter(|slot| slot.in_use)
        .count()
}
