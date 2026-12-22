// SPDX-License-Identifier: Apache-2.0
//! Futex-backed POSIX `pthread_mutex_*` and `pthread_cond_*` primitives (Gate G3).
//!
//! Uses a 3-state atomic futex protocol (`0 = unlocked`, `1 = locked`, `2 = contended`)
//! sleeping in RusticOS kernel `FUTEX_WAIT`/`FUTEX_WAKE` on guest targets and portable
//! spin-yield in host unit tests.

use core::sync::atomic::{AtomicU32, Ordering};

use crate::{EBUSY, EINVAL, c_int};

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
