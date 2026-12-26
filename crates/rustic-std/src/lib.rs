// SPDX-License-Identifier: Apache-2.0
//! `std`-compatible Platform Abstraction Layer (PAL) for `x86_64-unknown-rustic`
//! Ring-3 applications (Servo Readiness Gate G1 foundation).
//!
//! Layers idiomatic `time`, `sync`, `thread`, `io`, `fs`, and `net` APIs strictly
//! over RusticOS M7/M8 kernel capabilities (TSC/RTC clocks, futexes, SMP threads,
//! `PT_TLS`, and capability-scoped `VfsClient`/`RBus` handles) with zero ambient
//! root authority.
#![no_std]

extern crate alloc;

pub mod collections;
pub mod env;
pub mod fs;
pub mod io;
pub mod net;
pub mod poll;
pub mod sync;
pub mod thread;
pub mod time;

pub use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

/// Writes `s` to the RusticOS Ring-3 console (no-op on host unit tests).
pub fn console_print(s: &str) {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        let _ = rustic_sdk::runtime::console_write(s.as_bytes());
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        let _ = s;
    }
}

/// Writes `s` followed by a newline to the RusticOS Ring-3 console (no-op on host unit tests).
pub fn console_println(s: &str) {
    console_print(s);
    console_print("\n");
}
