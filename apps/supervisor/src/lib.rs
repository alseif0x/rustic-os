// SPDX-License-Identifier: Apache-2.0
//! Lean v2 bootstrap supervisor: launches the shell, serves bounded IPC queries,
//! reaps children, and coordinates clean shutdown.
#![no_std]
#![forbid(unsafe_code)]

pub mod control;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod services;
