// SPDX-License-Identifier: Apache-2.0
//! High-resolution monotonic and UTC wall-clock time syscalls (`44..=45`).
//!
//! Call numbers live in `44..=45`, disjoint from process (`0..=3`), IPC (`4..=8`),
//! block (`9..=14`), runtime (`15..=20`), heap (`21..=23`), VMO (`24..=29`),
//! thread (`30..=35`), and hw (`36..=43`). Errors reuse [`crate::runtime::Error`].
//!
//! | RAX | Name | RDI | RSI | RDX | Result |
//! | --- | --- | --- | --- | --- | --- |
//! | 44 | [`MONOTONIC_NS`] | 0 | 0 | 0 | Nanoseconds since kernel time anchor |
//! | 45 | [`WALL_NS`] | 0 | 0 | 0 | UTC nanoseconds since 1970-01-01T00:00:00Z |

pub use crate::runtime::Error;

/// Extension version of the time contract.
pub const VERSION: u32 = 1;

/// Read monotonic nanoseconds since kernel boot (TSC-backed with PIT fallback).
pub const MONOTONIC_NS: u64 = 44;
/// Read UTC wall-clock nanoseconds since Unix epoch (CMOS RTC anchor + monotonic delta).
pub const WALL_NS: u64 = 45;

/// Nanoseconds in one second.
pub const NANOS_PER_SEC: u64 = 1_000_000_000;
/// Nanoseconds in one millisecond.
pub const NANOS_PER_MILLI: u64 = 1_000_000;
/// Maximum bounded wait timeout accepted by futex/time waits (60 seconds).
pub const MAX_WAIT_TIMEOUT_NS: u64 = 60 * NANOS_PER_SEC;
