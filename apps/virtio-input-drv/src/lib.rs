// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 modern VirtIO 1.0+ input driver (`virtio-input`, `0x1af4:0x1052`).
//!
//! Pure VirtIO 1.2 §5.8 protocol constants, 1-page split-virtqueue layout math,
//! packed 8-byte `VirtioInputEvent` codecs, and 64-byte IPC wire frames live in
//! [`protocol`]; hardware PCIe MMIO/DMA polling and the Ring-3 IPC event loop
//! live in [`driver`]. Zero `unsafe` code is permitted across the library.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod driver;
pub mod protocol;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use driver::run;
