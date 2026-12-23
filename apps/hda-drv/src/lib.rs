// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 PCIe Intel High Definition Audio (`04:03`) driver.
//!
//! Exposes the exact 64-byte Audio IPC ABI (`SND_OP_INFO`/`SND_OP_SET_VOLUME`/
//! `SND_OP_PLAY_TONE`/`SND_OP_EXIT`) of `virtio-snd-drv` under `#![forbid(unsafe_code)]`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod driver;
pub mod protocol;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use driver::run;
