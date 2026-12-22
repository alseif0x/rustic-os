// SPDX-License-Identifier: Apache-2.0
//! `std::sys::pal::rustic::thread` SMP Ring-3 thread & `PT_TLS` bindings.

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use rustic_std::thread::{JoinHandle, spawn};
pub use rustic_std::thread::{current_id, sleep, yield_now};
