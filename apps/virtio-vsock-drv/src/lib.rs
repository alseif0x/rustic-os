// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 modern VirtIO 1.0 host<->guest stream driver supporting both
//! `virtio-vsock` (`0x1af4:0x1053`) and `virtio-serial` (`0x1af4:0x1043`).
//!
//! Pure protocol codecs, split-virtqueue layout math, and the `virtio-vsock`
//! connection/credit state machine live in [`protocol`]; hardware MMIO/DMA
//! execution stays in [`driver`]; IPC + shared-VMO request handling lives in
//! [`server`]. Zero `unsafe` code is permitted across the library.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod driver;
pub mod protocol;
pub mod server;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use server::run;
