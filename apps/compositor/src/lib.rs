// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 semantic-first desktop compositor (`rustic-compositor`).
//!
//! Owns the optional exclusive UEFI GOP linear framebuffer mapping (falling back
//! cleanly to an offscreen `640x480` surface when headless) and serves multi-window
//! semantic trees, draw-command scenes, FIFO action event queues, and strictly
//! bounded authorized region capture to `rbus-broker` over 64-byte IPC frames and
//! a 128 KiB shared VMO.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod service;
pub mod wire;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use service::run;
