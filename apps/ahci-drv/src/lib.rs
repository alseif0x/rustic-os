// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 bare-metal PCIe AHCI 1.3.1 SATA block driver (`apps/ahci-drv`).
//!
//! Pure AHCI 1.3.1 HBA/Port register offsets, Command List / FIS / PRDT codecs,
//! ATA `IDENTIFY DEVICE` geometry decoding, and the 64-byte block IPC wire codec
//! live in [`protocol`]; hardware PCIe MMIO/DMA execution lives in [`driver`];
//! IPC + shared-VMO request dispatch lives in [`server`]. Zero `unsafe` code is
//! permitted across the crate.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod driver;
pub mod protocol;
pub mod server;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use server::run;
