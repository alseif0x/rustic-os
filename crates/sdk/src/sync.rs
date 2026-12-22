// SPDX-License-Identifier: Apache-2.0
//! Futex-backed userspace synchronization primitives (`Mutex<T>` and `Condvar`).
//!
//! Uses a standard 3-state futex lock (`0` unlocked, `1` locked uncontended,
//! `2` locked with waiters) so uncontended lock/unlock performs zero syscalls.

use crate::thread;
use core::{
    cell::UnsafeCell,
    ops::{Deref, DerefMut},
    sync::atomic::{AtomicU32, Ordering},
};

const UNLOCKED: u32 = 0;
const LOCKED_UNCONTENDED: u32 = 1;
const LOCKED_CONTENDED: u32 = 2;

/// Mutual-exclusion lock backed by kernel [`thread::futex_wait`] / [`thread::futex_wake`].
pub struct Mutex<T> {
    state: AtomicU32,
    value: UnsafeCell<T>,
}

// SAFETY: `Mutex<T>` enforces exclusive access to `T` via atomic state transitions
// and kernel futex serialization, matching `std::sync::Mutex` send/sync bounds.
unsafe impl<T: Send> Send for Mutex<T> {}
// SAFETY: Shared references to `Mutex<T>` only access `T` while holding the lock.
unsafe impl<T: Send> Sync for Mutex<T> {}

/// RAII guard releasing [`Mutex`] on drop.
pub struct MutexGuard<'a, T> {
    lock: &'a Mutex<T>,
}

impl<T> Mutex<T> {
    /// Creates a new unlocked mutex wrapping `value`.
    pub const fn new(value: T) -> Self {
        Self {
            state: AtomicU32::new(UNLOCKED),
            value: UnsafeCell::new(value),
        }
    }

    /// Acquires the mutex, sleeping in the kernel futex queue if contended.
    pub fn lock(&self) -> MutexGuard<'_, T> {
        if self
            .state
            .compare_exchange(
                UNLOCKED,
                LOCKED_UNCONTENDED,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .is_err()
        {
            self.lock_contended();
        }
        MutexGuard { lock: self }
    }

    /// Attempts to acquire the mutex without blocking.
    pub fn try_lock(&self) -> Option<MutexGuard<'_, T>> {
        self.state
            .compare_exchange(
                UNLOCKED,
                LOCKED_UNCONTENDED,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .ok()
            .map(|_| MutexGuard { lock: self })
    }

    #[cold]
    fn lock_contended(&self) {
        let mut spins = 0u32;
        loop {
            let cur = self.state.load(Ordering::Relaxed);
            if cur == UNLOCKED {
                if self
                    .state
                    .compare_exchange(
                        UNLOCKED,
                        LOCKED_CONTENDED,
                        Ordering::Acquire,
                        Ordering::Relaxed,
                    )
                    .is_ok()
                {
                    return;
                }
                continue;
            }
            if cur == LOCKED_UNCONTENDED && spins < 16 {
                spins += 1;
                core::hint::spin_loop();
                continue;
            }
            if cur != LOCKED_CONTENDED {
                let _ = self.state.compare_exchange(
                    LOCKED_UNCONTENDED,
                    LOCKED_CONTENDED,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
            }
            let _ = thread::futex_wait(&self.state, LOCKED_CONTENDED, 0);
        }
    }

    fn unlock(&self) {
        if self.state.swap(UNLOCKED, Ordering::Release) == LOCKED_CONTENDED {
            let _ = thread::futex_wake(&self.state, 1);
        }
    }
}

impl<T> Deref for MutexGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        // SAFETY: Holding `MutexGuard` guarantees exclusive access to `self.lock.value`.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for MutexGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: Holding `MutexGuard` guarantees exclusive mutable access to `self.lock.value`.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for MutexGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.unlock();
    }
}

/// Condition variable backed by kernel [`thread::futex_wait`] / [`thread::futex_wake`].
pub struct Condvar {
    seq: AtomicU32,
}

impl Default for Condvar {
    fn default() -> Self {
        Self::new()
    }
}

impl Condvar {
    /// Creates a new condition variable.
    pub const fn new() -> Self {
        Self {
            seq: AtomicU32::new(0),
        }
    }

    /// Atomically releases `guard`, sleeps until notified (or spurious wake), and re-acquires the mutex.
    pub fn wait<'a, T>(&self, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
        let lock = guard.lock;
        let seen = self.seq.load(Ordering::Acquire);
        drop(guard);
        let _ = thread::futex_wait(&self.seq, seen, 0);
        lock.lock()
    }

    /// Sleeps until `condition(&mut value)` becomes true, handling spurious wakeups cleanly.
    pub fn wait_while<'a, T, F>(
        &self,
        mut guard: MutexGuard<'a, T>,
        mut condition: F,
    ) -> MutexGuard<'a, T>
    where
        F: FnMut(&mut T) -> bool,
    {
        while condition(&mut *guard) {
            guard = self.wait(guard);
        }
        guard
    }

    /// Wakes one thread waiting on this condition variable.
    pub fn notify_one(&self) {
        self.seq.fetch_add(1, Ordering::Release);
        let _ = thread::futex_wake(&self.seq, 1);
    }

    /// Wakes all threads waiting on this condition variable.
    pub fn notify_all(&self) {
        self.seq.fetch_add(1, Ordering::Release);
        let _ = thread::futex_wake(&self.seq, u32::MAX);
    }
}
