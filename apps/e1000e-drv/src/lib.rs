// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 PCIe Intel `e1000e` (`8086:10D3`, 82574L) Gigabit Ethernet
//! NIC driver (`apps/e1000e-drv`).
//!
//! Exposes the exact 64-byte IPC + shared-VMO Ethernet ABI of `virtio-net-drv`
//! under `#![forbid(unsafe_code)]`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod driver;
pub mod protocol;
pub mod server;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use server::run;
