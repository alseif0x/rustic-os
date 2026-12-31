// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 PCIe USB xHCI 1.2 + USB HID Boot Protocol Keyboard/Mouse driver.
//!
//! Exposes the exact 64-byte Input IPC ABI (`INPUT_OP_INFO`/`INPUT_OP_POLL`/`INPUT_OP_EXIT`
//! and packed `VirtioInputEvent`) of `virtio-input-drv` under `#![forbid(unsafe_code)]`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod block_proto;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod driver;
pub mod hid;
pub mod msc;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod msc_io;
pub mod net_proto;
pub mod port_policy;
pub mod protocol;
pub mod scratchpad;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod server;
pub mod slot_pool;
pub mod uac;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod uac_io;
pub mod usb_net;
pub mod usb_net_ext;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod usb_net_io;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use server::run;
