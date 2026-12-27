// SPDX-License-Identifier: Apache-2.0
//! Ring-3 VFS daemon serving `RusticFS` (over `virtio-blk-drv` IPC + VMO) and `TmpFs`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod blk_client;
pub mod branch_ops;
pub mod ext_ops;
pub mod server;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use server::run;
