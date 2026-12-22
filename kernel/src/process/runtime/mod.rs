// SPDX-License-Identifier: Apache-2.0
//! Guest process composition. Validation/policy stay in the no-unsafe library.
mod application;
mod block;
mod block_control;
mod error;
mod ipc_control;
mod loader;
mod manager;
mod native;
mod record;
mod smp_sched;
mod syscall;
mod tests;
mod text_cache;
mod waiters;
use error::Error;
pub(crate) use native::run as shell;
pub(crate) use tests::{verify, verify_block_ring3, verify_hardware, verify_nvme, verify_vfs};
