// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 i8042 PS/2 keyboard and auxiliary mouse driver (`ps2-drv`).
//!
//! Accesses only the kernel-allowlisted i8042 I/O ports (`0x60` data, `0x64` status/command)
//! through capability-gated `PORT_IN8`/`PORT_OUT8` syscalls, decodes Set-1 scancodes and
//! 3-byte PS/2 mouse packets via `rustic_ui::ps2`, and serves the unified 64-byte Input IPC
//! ABI (`INPUT_OP_INFO`/`POLL`/`EXIT`) consumed directly by `compositor`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod driver;
pub mod protocol;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use driver::run;
