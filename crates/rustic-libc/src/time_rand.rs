// SPDX-License-Identifier: Apache-2.0
//! POSIX `clock_gettime` and fail-closed capability-backed `getrandom` shims.

use crate::{
    EAGAIN, EFAULT, EINVAL, c_int, c_long, c_uint, c_void, clockid_t, set_errno, size_t, ssize_t,
};
use core::slice;

pub const CLOCK_REALTIME: clockid_t = 0;
pub const CLOCK_MONOTONIC: clockid_t = 1;

/// POSIX `struct timespec` (64-bit seconds + 64-bit nanoseconds).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct timespec {
    pub tv_sec: c_long,
    pub tv_nsec: c_long,
}

/// Trait implemented by explicit hardware/service entropy sources (e.g. `virtio-rng-drv`).
pub trait EntropyProvider {
    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), c_int>;
}

/// Reads either `CLOCK_MONOTONIC` (calibrated TSC `MONOTONIC_NS`) or `CLOCK_REALTIME`
/// (hardware CMOS/RTC `WALL_NS`).
///
/// # Safety
/// `tp` must point to valid writable `timespec` storage.
pub unsafe fn rustic_clock_gettime(clk_id: clockid_t, tp: *mut timespec) -> c_int {
    if tp.is_null() {
        set_errno(EFAULT);
        return -1;
    }
    let nanos: u64 = match clk_id {
        CLOCK_MONOTONIC => current_monotonic_ns(),
        CLOCK_REALTIME => current_wall_ns(),
        _ => {
            set_errno(EINVAL);
            return -1;
        }
    };
    let ts = timespec {
        tv_sec: (nanos / 1_000_000_000) as c_long,
        tv_nsec: (nanos % 1_000_000_000) as c_long,
    };
    // SAFETY: Caller guarantees `tp` points to valid writable `timespec` storage.
    unsafe { tp.write(ts) };
    0
}

/// Fills `buf[..len]` from an explicit capability-scoped [`EntropyProvider`].
///
/// Strictly fails closed (`-1`, `errno = EAGAIN`) when no entropy provider is attached;
/// never silently fabricates random bytes from timestamps or counters.
///
/// # Safety
/// `buf` must be valid for `len` writable bytes when `len > 0`.
pub unsafe fn rustic_getrandom<E: EntropyProvider>(
    provider: Option<&mut E>,
    buf: *mut c_void,
    len: size_t,
    flags: c_uint,
) -> ssize_t {
    if flags & !0x03 != 0 {
        set_errno(EINVAL);
        return -1;
    }
    if len == 0 {
        return 0;
    }
    if buf.is_null() {
        set_errno(EFAULT);
        return -1;
    }
    let Some(rng) = provider else {
        set_errno(EAGAIN);
        return -1;
    };
    // SAFETY: Caller guarantees `buf` is valid for `len` writable bytes.
    let out = unsafe { slice::from_raw_parts_mut(buf.cast::<u8>(), len) };
    match rng.fill_random(out) {
        Ok(()) => len as ssize_t,
        Err(err) => {
            set_errno(err);
            -1
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn current_monotonic_ns() -> u64 {
    rustic_sdk::time::monotonic_ns()
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn current_wall_ns() -> u64 {
    rustic_sdk::time::wall_ns()
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
fn current_monotonic_ns() -> u64 {
    use core::sync::atomic::{AtomicU64, Ordering};
    static HOST_MONO: AtomicU64 = AtomicU64::new(1_000_000_000);
    HOST_MONO.fetch_add(1_000_000, Ordering::Relaxed)
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
fn current_wall_ns() -> u64 {
    1_780_272_000u64 * 1_000_000_000
}
