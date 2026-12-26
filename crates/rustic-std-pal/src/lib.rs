// SPDX-License-Identifier: Apache-2.0
//! Concrete drop-in `std::sys::pal::rustic` Platform Abstraction Layer (PAL)
//! for `x86_64-unknown-rustic` Stage 2 Rust `std` bring-up.
//!
//! Layers strictly over `rustic-sdk`, `rustic-std`, and `rustic-libc` under
//! `#![no_std]` + `#![forbid(unsafe_code)]`, preserving RusticOS's capability
//! isolation with zero ambient host/root authority.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod fs;
pub mod io;
pub mod net;
pub mod os;
pub mod process;
pub mod sync;
pub mod thread;
pub mod time;

pub use rustic_std::{collections, env};

/// PAL contract version matching `targets/x86_64-unknown-rustic.json` (v3 adds `collections` & `env`).
pub const PAL_ABI_VERSION: u32 = 3;
/// Canonical target triple supported by this PAL.
pub const TARGET_TRIPLE: &str = "x86_64-unknown-rustic";
