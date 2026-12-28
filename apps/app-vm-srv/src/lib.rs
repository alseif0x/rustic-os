// SPDX-License-Identifier: Apache-2.0
//! Standalone Ring-3 App-Domain Micro-VM & Seamless Wayland Window Bridge (`/bin/app-vm-srv.elf`, `M102`).
//!
//! Runs under `#![no_std]` + `#![forbid(unsafe_code)]` with least-privilege `VM_GRANT`
//! (zero PCIe passthrough), mounting strictly confined `/home/<user>` into the guest via
//! `virtio-fs` (`0xD000_5000`, GSI 10) and bridging `APP-CTRL v1` (vsock port `5100`) and
//! `WL-BRIDGE v1` (vsock port `5102`) directly onto Aurora Forge native windows and `RBus`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod android_domain;
pub mod ios_domain;
pub mod mac_domain;
pub mod vfs_fs_backend;
pub mod vm_runner;
pub mod wine_domain;
pub mod wl_bridge;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use vm_runner::run;
