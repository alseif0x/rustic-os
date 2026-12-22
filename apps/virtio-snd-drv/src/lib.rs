// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 modern VirtIO 1.0 `virtio-snd` PCM audio driver (`1AF4:1059`).
//!
//! Executes real VirtIO 1.2 §5.14 `controlq` + `txq` PCM stream setup and fixed-point
//! stereo 48 kHz S16_LE tone playback under `#![forbid(unsafe_code)]`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod driver;
pub mod protocol;
pub mod server;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use server::run;
