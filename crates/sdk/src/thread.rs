// SPDX-License-Identifier: Apache-2.0
//! Safe wrappers for per-process user threads, `FS_BASE` TLS, and futex syscalls.
use crate::arch;
use core::sync::atomic::AtomicU32;
pub use rustic_abi::thread::{self as abi, Error};

/// Owned handle to a spawned worker thread; call [`JoinHandle::join`] to wait
/// for exit and reclaim its kernel stack and TCB.
#[derive(Debug)]
pub struct JoinHandle {
    tid: u64,
}

impl JoinHandle {
    /// Non-zero thread identifier assigned by the kernel on spawn.
    pub fn tid(&self) -> u64 {
        self.tid
    }

    /// Block until this thread exits, reclaim its stack and TCB, and return its exit code.
    pub fn join(self) -> Result<u64, Error> {
        // SAFETY: JOIN passes an integer thread identifier; no pointer crosses the call.
        Error::decode(unsafe { arch::call(abi::JOIN, self.tid, 0, 0) })
    }
}

/// Spawn a new worker thread at `entry(arg)` with initial `IA32_FS_BASE = fs_base`.
pub fn spawn(entry: extern "C" fn(u64) -> !, arg: u64, fs_base: u64) -> Result<JoinHandle, Error> {
    let entry_addr = entry as usize as u64;
    // SAFETY: SPAWN takes three integer words validated by the kernel (canonical
    // user entry RIP, opaque arg0, and canonical user or zero FS_BASE).
    let tid = Error::decode(unsafe { arch::call(abi::SPAWN, entry_addr, arg, fs_base) })?;
    if tid == 0 {
        return Err(Error::Protocol);
    }
    Ok(JoinHandle { tid })
}

/// Terminate the calling thread with `code` (exits the entire process if called
/// by the main thread).
pub fn exit(code: u64) -> ! {
    // SAFETY: EXIT takes one integer code and terminates the calling thread.
    unsafe {
        arch::call(abi::EXIT, code, 0, 0);
    }
    loop {
        core::hint::spin_loop();
    }
}

/// Return the calling thread's non-zero thread identifier.
pub fn id() -> u64 {
    // SAFETY: ID takes no arguments and returns an integer thread identifier.
    unsafe { arch::call(abi::ID, 0, 0, 0) }
}

/// Voluntarily yield the calling thread's scheduling turn.
pub fn yield_now() {
    // SAFETY: YIELD takes no arguments and returns after yielding one turn.
    let _ = unsafe { arch::call(abi::YIELD, 0, 0, 0) };
}

/// Update the calling thread's `IA32_FS_BASE` TLS pointer (zero clears TLS).
pub fn set_fs_base(addr: u64) -> Result<(), Error> {
    // SAFETY: SET_FS takes an integer address validated by the kernel as zero or
    // canonical lower-half user memory; no borrow is retained by the kernel.
    if Error::decode(unsafe { arch::call(abi::SET_FS, addr, 0, 0) })? != 0 {
        return Err(Error::Protocol);
    }
    Ok(())
}

/// Atomically compare `*atom == expected` and block until woken via [`futex_wake`]
/// or `timeout_ns` elapses (`timeout_ns == 0` waits indefinitely).
///
/// Returns `Err(Error::Busy)` if `*atom != expected` and `Err(Error::WouldBlock)` on timeout.
pub fn futex_wait(atom: &AtomicU32, expected: u32, timeout_ns: u64) -> Result<(), Error> {
    let addr = atom.as_ptr() as usize as u64;
    // SAFETY: `atom` is a live 4-byte-aligned user `AtomicU32`; the kernel reads
    // four bytes via `copy_from_user` and never retains a pointer after returning.
    if Error::decode(unsafe { arch::call(abi::FUTEX_WAIT, addr, u64::from(expected), timeout_ns) })?
        != 0
    {
        return Err(Error::Protocol);
    }
    Ok(())
}

/// Raw address variant of [`futex_wait`] for negative-test validation.
pub fn futex_wait_raw(addr: u64, expected: u32, timeout_ns: u64) -> Result<(), Error> {
    // SAFETY: Kernel validates `addr` alignment, canonical user bounds, and page mapping.
    if Error::decode(unsafe { arch::call(abi::FUTEX_WAIT, addr, u64::from(expected), timeout_ns) })?
        != 0
    {
        return Err(Error::Protocol);
    }
    Ok(())
}

/// Wake up to `max_wake` sibling threads blocked in [`futex_wait`] on `atom`.
pub fn futex_wake(atom: &AtomicU32, max_wake: u32) -> Result<u64, Error> {
    let addr = atom.as_ptr() as usize as u64;
    // SAFETY: `atom` is a live 4-byte-aligned user `AtomicU32`; kernel only matches `addr`.
    Error::decode(unsafe { arch::call(abi::FUTEX_WAKE, addr, u64::from(max_wake), 0) })
}
