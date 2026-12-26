// SPDX-License-Identifier: Apache-2.0
//! Narrow Ring-0 non-blocking atomic try-lock adapter around [`KlogRing`].
//!
//! Ownership & Concurrency Invariants:
//! - `KLOG` resides permanently in static `.bss` with zero heap allocations,
//!   available from the very first COM1 log line through terminal panics.
//! - Every access acquires `KLOG_LOCK` via a non-blocking atomic `compare_exchange`
//!   (and releases it on guard drop), guaranteeing zero deadlocks and zero
//!   aliasing even if an interrupt or kernel panic preempts an active writer.

use core::{
    cell::UnsafeCell,
    sync::atomic::{AtomicBool, Ordering},
};
use rustic_kernel::{boot::fb_console::ConsoleLogRing, klog::KlogRing};

struct SyncCell<T>(UnsafeCell<T>);
// SAFETY: `KLOG` is exclusively accessed while `KLOG_LOCK` is held via `KlogGuard`
// (`Acquire` on entry, `Release` on drop); no reference ever outlives the guard.
unsafe impl<T: Send> Sync for SyncCell<T> {}

static KLOG_LOCK: AtomicBool = AtomicBool::new(false);
static KLOG: SyncCell<KlogRing> = SyncCell(UnsafeCell::new(KlogRing::new()));

struct KlogGuard;

impl KlogGuard {
    #[inline]
    fn try_acquire() -> Option<Self> {
        KLOG_LOCK
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
            .then_some(Self)
    }
}

impl Drop for KlogGuard {
    #[inline]
    fn drop(&mut self) {
        KLOG_LOCK.store(false, Ordering::Release);
    }
}

/// Appends raw kernel diagnostic bytes into the global Ring-0 log ring without blocking.
pub(crate) fn record(bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    let Some(_guard) = KlogGuard::try_acquire() else {
        return;
    };
    // SAFETY: `_guard` enforces exclusive mutable access to `KLOG` for the duration of this call.
    unsafe {
        (*KLOG.0.get()).push_bytes(bytes);
    }
}

/// Copies up to `dst.len()` chronological tail bytes from the global Ring-0 log ring.
///
/// Uses a strictly bounded non-blocking retry loop so transient SMP writer contention
/// does not drop reads while guaranteeing deadlock-freedom.
pub(crate) fn read_tail(dst: &mut [u8]) -> usize {
    if dst.is_empty() {
        return 0;
    }
    let mut guard = None;
    for _ in 0..64 {
        if let Some(g) = KlogGuard::try_acquire() {
            guard = Some(g);
            break;
        }
        core::hint::spin_loop();
    }
    let Some(_guard) = guard else {
        return 0;
    };
    // SAFETY: `_guard` guarantees no concurrent writer mutates `KLOG` during this read.
    unsafe { (*KLOG.0.get()).read_tail(dst) }
}

/// Captures a best-effort lock-free snapshot of the most recent printable kernel log
/// lines for bare-metal on-screen panic diagnostics. Returns `None` if contended or empty.
pub(crate) fn snapshot_console_ring() -> Option<ConsoleLogRing> {
    let _guard = KlogGuard::try_acquire()?;
    let mut out = ConsoleLogRing::new();
    // SAFETY: `_guard` guarantees no concurrent writer mutates `KLOG` while copying lines.
    unsafe {
        (*KLOG.0.get()).copy_tail_to_console_ring(&mut out);
    }
    (!out.is_empty()).then_some(out)
}
