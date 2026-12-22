// SPDX-License-Identifier: Apache-2.0
//! Futex-backed synchronization primitives (`Mutex`, `Condvar`, `RwLock`, `Barrier`,
//! and `OnceLock`) matching Rust `std::sync` semantics.
//!
//! On the RusticOS guest target (`x86_64-unknown-none`), contention sleeps in the
//! kernel `FUTEX_WAIT`/`FUTEX_WAKE` queues with zero busy-spinning. On host unit
//! tests, a portable atomic backend exercises identical state machines.

pub use alloc::sync::{Arc, Weak};
use core::{
    cell::UnsafeCell,
    mem::MaybeUninit,
    ops::{Deref, DerefMut},
    sync::atomic::{AtomicU8, Ordering},
};

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use rustic_sdk::sync::{Condvar, Mutex, MutexGuard};

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
mod host_sync {
    use core::{
        cell::UnsafeCell,
        ops::{Deref, DerefMut},
        sync::atomic::{AtomicU32, Ordering},
    };

    /// Host-testable mutex mirroring `rustic_sdk::sync::Mutex`.
    pub struct Mutex<T> {
        locked: AtomicU32,
        value: UnsafeCell<T>,
    }

    // SAFETY: `Mutex` enforces exclusive access through `locked` atomic CAS.
    unsafe impl<T: Send> Send for Mutex<T> {}
    // SAFETY: Shared references access `T` only while holding `MutexGuard`.
    unsafe impl<T: Send> Sync for Mutex<T> {}

    pub struct MutexGuard<'a, T> {
        lock: &'a Mutex<T>,
    }

    impl<T> Mutex<T> {
        pub const fn new(value: T) -> Self {
            Self {
                locked: AtomicU32::new(0),
                value: UnsafeCell::new(value),
            }
        }

        pub fn lock(&self) -> MutexGuard<'_, T> {
            while self
                .locked
                .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                core::hint::spin_loop();
            }
            MutexGuard { lock: self }
        }

        pub fn try_lock(&self) -> Option<MutexGuard<'_, T>> {
            self.locked
                .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
                .ok()
                .map(|_| MutexGuard { lock: self })
        }
    }

    impl<T> Deref for MutexGuard<'_, T> {
        type Target = T;
        fn deref(&self) -> &Self::Target {
            // SAFETY: Holding `MutexGuard` guarantees exclusive ownership of `value`.
            unsafe { &*self.lock.value.get() }
        }
    }

    impl<T> DerefMut for MutexGuard<'_, T> {
        fn deref_mut(&mut self) -> &mut Self::Target {
            // SAFETY: Holding `MutexGuard` guarantees exclusive mutable ownership of `value`.
            unsafe { &mut *self.lock.value.get() }
        }
    }

    impl<T> Drop for MutexGuard<'_, T> {
        fn drop(&mut self) {
            self.lock.locked.store(0, Ordering::Release);
        }
    }

    /// Host-testable condition variable mirroring `rustic_sdk::sync::Condvar`.
    pub struct Condvar {
        seq: AtomicU32,
    }

    impl Default for Condvar {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Condvar {
        pub const fn new() -> Self {
            Self {
                seq: AtomicU32::new(0),
            }
        }

        pub fn wait<'a, T>(&self, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
            let lock = guard.lock;
            let seen = self.seq.load(Ordering::Acquire);
            drop(guard);
            while self.seq.load(Ordering::Acquire) == seen {
                core::hint::spin_loop();
            }
            lock.lock()
        }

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

        pub fn notify_one(&self) {
            self.seq.fetch_add(1, Ordering::Release);
        }

        pub fn notify_all(&self) {
            self.seq.fetch_add(1, Ordering::Release);
        }
    }
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
pub use host_sync::{Condvar, Mutex, MutexGuard};

struct RwState {
    readers: usize,
    writer_active: bool,
    waiting_writers: usize,
}

/// Reader-writer lock allowing concurrent shared readers or one exclusive writer,
/// backed by futex [`Mutex`] + [`Condvar`] with writer preference.
pub struct RwLock<T> {
    state: Mutex<RwState>,
    readers_cv: Condvar,
    writers_cv: Condvar,
    value: UnsafeCell<T>,
}

// SAFETY: `RwLock<T>` transfers ownership of `T` safely when `T: Send`.
unsafe impl<T: Send> Send for RwLock<T> {}
// SAFETY: Shared references may be read concurrently (`T: Sync`) and mutated exclusively (`T: Send`).
unsafe impl<T: Send + Sync> Sync for RwLock<T> {}

/// Shared reader guard for [`RwLock`].
pub struct RwLockReadGuard<'a, T> {
    lock: &'a RwLock<T>,
}

/// Exclusive writer guard for [`RwLock`].
pub struct RwLockWriteGuard<'a, T> {
    lock: &'a RwLock<T>,
}

impl<T> RwLock<T> {
    /// Creates an unlocked `RwLock` wrapping `value`.
    pub const fn new(value: T) -> Self {
        Self {
            state: Mutex::new(RwState {
                readers: 0,
                writer_active: false,
                waiting_writers: 0,
            }),
            readers_cv: Condvar::new(),
            writers_cv: Condvar::new(),
            value: UnsafeCell::new(value),
        }
    }

    /// Acquires shared read access, blocking if a writer holds or is waiting for the lock.
    pub fn read(&self) -> RwLockReadGuard<'_, T> {
        let mut st = self.state.lock();
        st = self
            .readers_cv
            .wait_while(st, |s| s.writer_active || s.waiting_writers > 0);
        st.readers += 1;
        drop(st);
        RwLockReadGuard { lock: self }
    }

    /// Attempts to acquire shared read access without blocking.
    pub fn try_read(&self) -> Option<RwLockReadGuard<'_, T>> {
        let mut st = self.state.try_lock()?;
        if st.writer_active || st.waiting_writers > 0 {
            return None;
        }
        st.readers += 1;
        drop(st);
        Some(RwLockReadGuard { lock: self })
    }

    /// Acquires exclusive write access, blocking until all readers and writers exit.
    pub fn write(&self) -> RwLockWriteGuard<'_, T> {
        let mut st = self.state.lock();
        st.waiting_writers += 1;
        st = self
            .writers_cv
            .wait_while(st, |s| s.writer_active || s.readers > 0);
        st.waiting_writers -= 1;
        st.writer_active = true;
        drop(st);
        RwLockWriteGuard { lock: self }
    }

    /// Attempts to acquire exclusive write access without blocking.
    pub fn try_write(&self) -> Option<RwLockWriteGuard<'_, T>> {
        let mut st = self.state.try_lock()?;
        if st.writer_active || st.readers > 0 {
            return None;
        }
        st.writer_active = true;
        drop(st);
        Some(RwLockWriteGuard { lock: self })
    }
}

impl<T> Deref for RwLockReadGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &Self::Target {
        // SAFETY: `state.readers > 0` excludes any active writer for this guard's lifetime.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> Drop for RwLockReadGuard<'_, T> {
    fn drop(&mut self) {
        let mut st = self.lock.state.lock();
        st.readers -= 1;
        let wake_writer = st.readers == 0 && st.waiting_writers > 0;
        drop(st);
        if wake_writer {
            self.lock.writers_cv.notify_one();
        }
    }
}

impl<T> Deref for RwLockWriteGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &Self::Target {
        // SAFETY: `state.writer_active == true` guarantees exclusive ownership.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for RwLockWriteGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: `state.writer_active == true` guarantees exclusive mutable ownership.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for RwLockWriteGuard<'_, T> {
    fn drop(&mut self) {
        let mut st = self.lock.state.lock();
        st.writer_active = false;
        let wake_writer = st.waiting_writers > 0;
        drop(st);
        if wake_writer {
            self.lock.writers_cv.notify_one();
        } else {
            self.lock.readers_cv.notify_all();
        }
    }
}

struct BarrierState {
    count: usize,
    generation: u64,
}

/// Reusable multi-thread rendezvous barrier backed by futex [`Mutex`] + [`Condvar`].
pub struct Barrier {
    num_threads: usize,
    state: Mutex<BarrierState>,
    cv: Condvar,
}

/// Outcome returned from [`Barrier::wait`]; exactly one thread per generation is the leader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BarrierWaitResult {
    is_leader: bool,
}

impl BarrierWaitResult {
    /// Returns `true` for the single thread that triggered release of this barrier generation.
    pub const fn is_leader(self) -> bool {
        self.is_leader
    }
}

impl Barrier {
    /// Creates a barrier synchronizing `n` threads (clamped to `>= 1`).
    pub const fn new(n: usize) -> Self {
        Self {
            num_threads: if n == 0 { 1 } else { n },
            state: Mutex::new(BarrierState {
                count: 0,
                generation: 0,
            }),
            cv: Condvar::new(),
        }
    }

    /// Blocks the calling thread until all `n` threads have reached the barrier.
    pub fn wait(&self) -> BarrierWaitResult {
        let mut st = self.state.lock();
        let my_gen = st.generation;
        st.count += 1;
        if st.count >= self.num_threads {
            st.count = 0;
            st.generation = st.generation.wrapping_add(1);
            drop(st);
            self.cv.notify_all();
            BarrierWaitResult { is_leader: true }
        } else {
            let _st = self.cv.wait_while(st, |s| s.generation == my_gen);
            BarrierWaitResult { is_leader: false }
        }
    }
}

const ONCE_EMPTY: u8 = 0;
const ONCE_INITING: u8 = 1;
const ONCE_READY: u8 = 2;

/// Thread-safe one-time initialization cell matching `std::sync::OnceLock`.
pub struct OnceLock<T> {
    state: AtomicU8,
    init_lock: Mutex<()>,
    value: UnsafeCell<MaybeUninit<T>>,
}

// SAFETY: `OnceLock<T>` transfers ownership of `T` safely when `T: Send`.
unsafe impl<T: Send> Send for OnceLock<T> {}
// SAFETY: Shared references read `T` only after `Release`/`Acquire` publish (`T: Sync`).
unsafe impl<T: Send + Sync> Sync for OnceLock<T> {}

impl<T> Default for OnceLock<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> OnceLock<T> {
    /// Creates an empty [`OnceLock`].
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(ONCE_EMPTY),
            init_lock: Mutex::new(()),
            value: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    /// Returns `Some(&T)` if initialized, using a wait-free atomic load.
    pub fn get(&self) -> Option<&T> {
        if self.state.load(Ordering::Acquire) == ONCE_READY {
            // SAFETY: `ONCE_READY` was stored with `Ordering::Release` after initializing `value`.
            Some(unsafe { (*self.value.get()).assume_init_ref() })
        } else {
            None
        }
    }

    /// Attempts to initialize the cell with `value`, returning `Err(value)` if already set.
    pub fn set(&self, value: T) -> Result<(), T> {
        if self.state.load(Ordering::Acquire) == ONCE_READY {
            return Err(value);
        }
        let _guard = self.init_lock.lock();
        if self.state.load(Ordering::Acquire) == ONCE_READY {
            return Err(value);
        }
        self.state.store(ONCE_INITING, Ordering::Relaxed);
        // SAFETY: `init_lock` serializes writers and `state != ONCE_READY`.
        unsafe { (*self.value.get()).write(value) };
        self.state.store(ONCE_READY, Ordering::Release);
        Ok(())
    }

    /// Gets the value, initializing it with `f` if empty.
    pub fn get_or_init<F: FnOnce() -> T>(&self, f: F) -> &T {
        if let Some(val) = self.get() {
            return val;
        }
        let _guard = self.init_lock.lock();
        if let Some(val) = self.get() {
            return val;
        }
        self.state.store(ONCE_INITING, Ordering::Relaxed);
        let value = f();
        // SAFETY: `init_lock` serializes writers and `state != ONCE_READY`.
        unsafe { (*self.value.get()).write(value) };
        self.state.store(ONCE_READY, Ordering::Release);
        // SAFETY: Just initialized and published with `Ordering::Release`.
        unsafe { (*self.value.get()).assume_init_ref() }
    }
}

impl<T> Drop for OnceLock<T> {
    fn drop(&mut self) {
        if *self.state.get_mut() == ONCE_READY {
            // SAFETY: `&mut self` grants exclusive access and `ONCE_READY` proves initialization.
            unsafe { self.value.get_mut().assume_init_drop() };
        }
    }
}
