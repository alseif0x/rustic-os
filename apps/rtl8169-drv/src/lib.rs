// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 Realtek `RTL8168`/`RTL8169`/`RTL8136` GbE PCIe and `RTL8139`
//! Ethernet NIC driver (`10EC:8168`, `10EC:8169`, `10EC:8136`, `10EC:8139`).
//!
//! Exposes the identical 64-byte + VMO Ethernet IPC ABI of `virtio-net-drv` and
//! `e1000e-drv` under `#![forbid(unsafe_code)]`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod driver;
pub mod protocol;
pub mod server;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use server::run;
