// SPDX-License-Identifier: Apache-2.0
//! Closure-based Ring-3 thread spawning, joining, yielding, and futex-backed
//! [`sleep`] built on M7/M8 kernel threads (`30..=35`, `46..=47`) and `PT_TLS`.

use crate::time::Duration;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::Duration;
    use crate::sync::{Arc, Mutex};
    use alloc::boxed::Box;
    use core::sync::atomic::AtomicU32;
    use rustic_sdk::thread::{self as sdk_thread, Error, JoinHandle as RawJoinHandle};

    /// Typed join handle returning `T` produced by a spawned closure thread.
    pub struct JoinHandle<T> {
        raw: RawJoinHandle,
        result: Arc<Mutex<Option<T>>>,
    }

    impl<T> JoinHandle<T> {
        /// Returns the kernel thread identifier of the spawned worker.
        pub fn tid(&self) -> u64 {
            self.raw.tid()
        }

        /// Waits for the spawned thread to finish, reclaiming its kernel stack and
        /// returning the closure's value `T`.
        pub fn join(self) -> Result<T, Error> {
            let code = self.raw.join()?;
            if code != 0 {
                return Err(Error::Protocol);
            }
            self.result.lock().take().ok_or(Error::Protocol)
        }
    }

    struct SpawnPacket<F, T> {
        func: F,
        slot: Arc<Mutex<Option<T>>>,
    }

    extern "C" fn trampoline<F, T>(raw_ptr: u64) -> !
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        {
            // SAFETY: `raw_ptr` was produced by `Box::into_raw(Box::new(SpawnPacket))` in
            // `spawn` and is reclaimed exactly once here inside the spawned worker thread.
            // The explicit block guarantees both `Box` and `Arc` drop before `exit` diverges.
            let packet = unsafe { Box::from_raw(raw_ptr as usize as *mut SpawnPacket<F, T>) };
            let SpawnPacket { func, slot } = *packet;
            let value = func();
            *slot.lock() = Some(value);
        }
        sdk_thread::exit(0)
    }

    /// Spawns a new Ring-3 OS thread executing `f`, returning a typed [`JoinHandle`].
    ///
    /// Passes `fs_base = 0` so executables with an ELF `PT_TLS` segment automatically
    /// receive an initialized Variant-II thread-local storage block from the kernel.
    pub fn spawn<F, T>(f: F) -> Result<JoinHandle<T>, Error>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let result = Arc::new(Mutex::new(None));
        let packet = Box::new(SpawnPacket {
            func: f,
            slot: Arc::clone(&result),
        });
        let raw_ptr = Box::into_raw(packet) as usize as u64;
        match sdk_thread::spawn(trampoline::<F, T>, raw_ptr, 0) {
            Ok(raw) => Ok(JoinHandle { raw, result }),
            Err(err) => {
                // SAFETY: Kernel refused spawn, so `trampoline` will never run; reclaim packet.
                let _ = unsafe { Box::from_raw(raw_ptr as usize as *mut SpawnPacket<F, T>) };
                Err(err)
            }
        }
    }

    /// Voluntarily yields the current thread's scheduling slice.
    pub fn yield_now() {
        sdk_thread::yield_now();
    }

    /// Returns the calling thread's kernel thread identifier.
    pub fn current_id() -> u64 {
        sdk_thread::id()
    }

    /// Sleeps the calling thread for at least `duration` using kernel timed `FUTEX_WAIT`
    /// without busy-spinning.
    pub fn sleep(duration: Duration) {
        let mut remaining = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        if remaining == 0 {
            return;
        }
        let dummy = AtomicU32::new(0);
        let max_slice = rustic_sdk::time::abi::MAX_WAIT_TIMEOUT_NS;
        while remaining > 0 {
            let chunk = remaining.min(max_slice);
            let _ = sdk_thread::futex_wait(&dummy, 0, chunk);
            remaining -= chunk;
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::{JoinHandle, current_id, sleep, spawn, yield_now};

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
pub fn yield_now() {
    core::hint::spin_loop();
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
pub fn sleep(_duration: Duration) {}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
pub fn current_id() -> u64 {
    1
}
