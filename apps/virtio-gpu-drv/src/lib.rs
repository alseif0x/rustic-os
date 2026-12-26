// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 modern VirtIO 1.0 `virtio-gpu` 2D scanout driver (`1AF4:1050`).
//!
//! Executes real VirtIO GPU 2D `controlq` commands (`GET_DISPLAY_INFO`,
//! `RESOURCE_CREATE_2D`, `RESOURCE_ATTACH_BACKING`, `SET_SCANOUT`,
//! `TRANSFER_TO_HOST_2D`, `RESOURCE_FLUSH`, `RESOURCE_UNREF`) under
//! `#![forbid(unsafe_code)]` and exposes a clean VMO-backed present IPC ABI.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod driver;
pub mod protocol;
pub mod server;
pub mod virgl;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use server::run;
