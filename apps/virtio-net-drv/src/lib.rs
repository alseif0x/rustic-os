// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 modern VirtIO 1.0 Ethernet driver (`virtio-net`, `0x1af4:0x1041`).
//!
//! Pure protocol constants, 16-page split-virtqueue DMA layout math, MAC packing,
//! and 64-byte IPC wire codecs live in [`protocol`]; hardware PCI MMIO/DMA
//! execution lives in [`driver`]; IPC + shared-VMO frame dispatch lives in [`server`].
//! Zero `unsafe` code is permitted across the library.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod driver;
pub mod protocol;
pub mod server;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use server::run;
