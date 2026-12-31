// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 bare-metal PCIe NVMe 1.4 block driver (`apps/nvme-drv`).
//!
//! Pure NVMe 1.4 register offsets, doorbell math, SQE builders, CQE and
//! Identify Namespace decoders, and the 64-byte block IPC wire codec live in
//! [`protocol`]; hardware PCIe MMIO/DMA execution lives in [`driver`]; IPC +
//! shared-VMO request dispatch lives in [`server`]. Zero `unsafe` code is
//! permitted across the library.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod driver;
pub mod protocol;
pub mod queue;
pub mod server;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use server::run;
