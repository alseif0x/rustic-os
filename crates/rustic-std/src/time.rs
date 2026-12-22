// SPDX-License-Identifier: Apache-2.0
//! High-resolution monotonic [`Instant`] (calibrated TSC) and UTC wall-clock
//! [`SystemTime`] (hardware CMOS RTC) built on M7.1 time syscalls (`44..=45`).
#![forbid(unsafe_code)]

use core::fmt;
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
use core::sync::atomic::{AtomicU64, Ordering};
pub use core::time::Duration;

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
static HOST_MONO_NS: AtomicU64 = AtomicU64::new(1_000_000_000);
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
static HOST_WALL_NS: AtomicU64 = AtomicU64::new(1_760_000_000_000_000_000);

fn read_monotonic_ns() -> u64 {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        rustic_sdk::time::monotonic_ns()
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        HOST_MONO_NS.fetch_add(1_000, Ordering::Relaxed)
    }
}

fn read_wall_ns() -> u64 {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        rustic_sdk::time::wall_ns()
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        HOST_WALL_NS.load(Ordering::Relaxed)
    }
}

/// Error returned when subtracting a later [`SystemTime`] from an earlier one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemTimeError(Duration);

impl SystemTimeError {
    /// Positive duration by which the second timestamp exceeded the first.
    pub const fn duration(&self) -> Duration {
        self.0
    }
}

impl fmt::Display for SystemTimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "second time provided was later than self")
    }
}

impl core::error::Error for SystemTimeError {}

/// Monotonically non-decreasing clock measurement backed by kernel calibrated TSC.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant {
    nanos: u64,
}

impl Instant {
    /// Captures the current monotonic timestamp.
    pub fn now() -> Self {
        Self {
            nanos: read_monotonic_ns(),
        }
    }

    /// Constructs an [`Instant`] from raw nanoseconds since boot (useful in tests).
    pub const fn from_nanos(nanos: u64) -> Self {
        Self { nanos }
    }

    /// Raw monotonic nanoseconds since boot.
    pub const fn as_nanos(self) -> u64 {
        self.nanos
    }

    /// Returns the elapsed duration since `earlier`, or `None` if `earlier > self`.
    pub fn checked_duration_since(self, earlier: Self) -> Option<Duration> {
        self.nanos
            .checked_sub(earlier.nanos)
            .map(Duration::from_nanos)
    }

    /// Returns the elapsed duration since `earlier`, saturating at zero.
    pub fn saturating_duration_since(self, earlier: Self) -> Duration {
        Duration::from_nanos(self.nanos.saturating_sub(earlier.nanos))
    }

    /// Returns the elapsed duration since `earlier` (saturating at zero to match modern `std`).
    pub fn duration_since(self, earlier: Self) -> Duration {
        self.saturating_duration_since(earlier)
    }

    /// Returns the amount of monotonic time elapsed since this instant was captured.
    pub fn elapsed(self) -> Duration {
        Self::now().saturating_duration_since(self)
    }

    /// Returns `Some(self + duration)` if it fits within `u64` nanoseconds.
    pub fn checked_add(self, duration: Duration) -> Option<Self> {
        let delta = u64::try_from(duration.as_nanos()).ok()?;
        self.nanos.checked_add(delta).map(|nanos| Self { nanos })
    }

    /// Returns `Some(self - duration)` if it does not underflow.
    pub fn checked_sub(self, duration: Duration) -> Option<Self> {
        let delta = u64::try_from(duration.as_nanos()).ok()?;
        self.nanos.checked_sub(delta).map(|nanos| Self { nanos })
    }
}

/// UTC wall-clock timestamp backed by kernel hardware CMOS RTC (`WALL_NS = 45`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SystemTime {
    nanos_since_epoch: u64,
}

/// The Unix epoch (`1970-01-01T00:00:00Z`).
pub const UNIX_EPOCH: SystemTime = SystemTime {
    nanos_since_epoch: 0,
};

impl SystemTime {
    /// Captures the current UTC wall-clock timestamp.
    pub fn now() -> Self {
        Self {
            nanos_since_epoch: read_wall_ns(),
        }
    }

    /// Constructs a [`SystemTime`] from nanoseconds since [`UNIX_EPOCH`].
    pub const fn from_unix_nanos(nanos_since_epoch: u64) -> Self {
        Self { nanos_since_epoch }
    }

    /// Returns the elapsed time from `earlier` to `self`, or `Err(SystemTimeError)` if `earlier > self`.
    pub fn duration_since(self, earlier: Self) -> Result<Duration, SystemTimeError> {
        if self.nanos_since_epoch >= earlier.nanos_since_epoch {
            Ok(Duration::from_nanos(
                self.nanos_since_epoch - earlier.nanos_since_epoch,
            ))
        } else {
            Err(SystemTimeError(Duration::from_nanos(
                earlier.nanos_since_epoch - self.nanos_since_epoch,
            )))
        }
    }

    /// Returns the elapsed time since `self` was captured.
    pub fn elapsed(self) -> Result<Duration, SystemTimeError> {
        Self::now().duration_since(self)
    }

    /// Returns `Some(self + duration)` if it fits in `u64` nanoseconds.
    pub fn checked_add(self, duration: Duration) -> Option<Self> {
        let delta = u64::try_from(duration.as_nanos()).ok()?;
        self.nanos_since_epoch
            .checked_add(delta)
            .map(|nanos_since_epoch| Self { nanos_since_epoch })
    }

    /// Returns `Some(self - duration)` if it does not precede [`UNIX_EPOCH`].
    pub fn checked_sub(self, duration: Duration) -> Option<Self> {
        let delta = u64::try_from(duration.as_nanos()).ok()?;
        self.nanos_since_epoch
            .checked_sub(delta)
            .map(|nanos_since_epoch| Self { nanos_since_epoch })
    }
}
