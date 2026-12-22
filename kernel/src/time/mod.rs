// SPDX-License-Identifier: Apache-2.0
//! Allocation-free deadlines, pure CMOS RTC calendar decoding, and TSC nanosecond math.
mod deadline;
pub mod rtc;
mod waits;

pub use deadline::{Deadline, Overflow, ticks_to_nanos};
pub use waits::{WaitError, WaitSet};
