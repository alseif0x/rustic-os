// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 modern VirtIO 1.0 entropy driver (`virtio-rng`, `0x1af4:0x1044`).
//!
//! Pure protocol constants, split-virtqueue layout math, and 64-byte IPC wire
//! codecs live in [`protocol`]; hardware PCI MMIO/DMA execution lives in
//! [`driver`]; IPC + shared-VMO request dispatch lives in [`server`].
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
