// SPDX-License-Identifier: Apache-2.0
//! Native SDK providing bounded explicit memory and a guest `#[global_allocator]`
//! in [`memory`]. Runtime entry points exist only on the guest target.
#![no_std]

extern crate alloc;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod arch;
pub mod block;
#[forbid(unsafe_code)]
pub mod cpuid;
pub mod entropy;
pub mod error;
pub mod hw;
pub mod ipc;
pub mod memory;
#[forbid(unsafe_code)]
pub mod personal_api;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod process;
#[forbid(unsafe_code)]
pub mod rbus;
pub mod ring;
pub mod rpc;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod runtime;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod startup;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod sync;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod thread;
pub mod time;
#[forbid(unsafe_code)]
pub mod ui_kit;
#[forbid(unsafe_code)]
pub mod vfs;
pub mod vm;
pub mod vmo;
pub use error::Error;
pub use rustic_abi as abi;
