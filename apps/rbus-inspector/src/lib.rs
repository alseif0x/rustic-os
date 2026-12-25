// SPDX-License-Identifier: Apache-2.0
//! Standalone disk-resident Ring-3 graphical Live `RBus` Inspector (`/bin/rbus-inspector.elf`).
//!
//! Provides real-time OS-wide observability over `RBus`:
//! - `Subjects`: live active PIDs, scoped `ADR-0002` capability grants, TTLs, CoW missions,
//!   and 1-click per-PID revocation (`audit.revoke_pid`).
//! - `Events`: unified real-time stream of `audit.tail`, `workflow.events`, and `workflow.runs`.
//! - `Services`: live `RBus` service catalog (`List`), per-app firewall counters, and registered
//!   deterministic offline Rustic Workflows with 1-click offline execution (`workflow.run`).
//! - `UI Trees`: live semantic DOM explorer across every open desktop window (`ui.windows` +
//!   `ui.tree`).
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod app;

use alloc::string::String;

/// Decodes the UTF-8 invocation argument string from the bootstrap argument VMO.
pub fn decode_arg_vmo(vmo_bytes: &[u8], arg_len: u64) -> Option<String> {
    let len = usize::try_from(arg_len).ok()?;
    if len == 0 || len > vmo_bytes.len() {
        return None;
    }
    let raw = core::str::from_utf8(&vmo_bytes[..len]).ok()?.trim();
    if raw.is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    Some(String::from(raw))
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use alloc::string::String;
    use alloc::vec::Vec;

    use rustic_sdk::{
        ipc::Endpoint,
        rbus::{CallRequest, CallResponse, RBusClient, RBusError},
        runtime, thread,
        vmo::Vmo,
    };

    use super::decode_arg_vmo;
    use crate::app::{InspectorBus, InspectorConfig, InspectorFailure, execute};

    const IDLE_POLL_SLEEP_TICKS: u64 = 4;

    struct GuestInspectorBus {
        client: RBusClient,
    }

    impl InspectorBus for GuestInspectorBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            self.client.call(req)
        }

        fn list_services(&mut self) -> Result<Vec<String>, RBusError> {
            self.client.list()
        }

        fn clock_ticks(&self) -> u64 {
            runtime::clock()
        }

        fn sleep_briefly(&mut self) {
            let ep = self.client.endpoint_token();
            if ep != 0 {
                let _ = runtime::wait_set(&[ep], IDLE_POLL_SLEEP_TICKS);
            } else {
                thread::yield_now();
            }
        }
    }

    fn emit_failure(stage: &'static str, reason: &str, code: u64) -> u64 {
        let failure = InspectorFailure {
            stage,
            reason: String::from(reason),
            exit_code: code,
        };
        let line = failure.format_line();
        let _ = runtime::console_write(line.as_bytes());
        code
    }

    /// Guest entry point invoked with `(rbus_ep, arg_vmo_handle, arg_len)`.
    pub fn run(rbus_ep: u64, arg_vmo_handle: u64, arg_len: u64) -> u64 {
        let raw_args = if arg_vmo_handle != 0 {
            let vmo = Vmo::from_handle(arg_vmo_handle);
            let decoded = if arg_len == 0 {
                Ok(String::new())
            } else {
                match vmo.map(false) {
                    Ok(mapping) => {
                        let res = decode_arg_vmo(mapping.as_slice(), arg_len).ok_or("invalid_args");
                        let _ = mapping.unmap();
                        res
                    }
                    Err(_) => Err("arg_vmo_map_failed"),
                }
            };
            let _ = vmo.close();
            decoded
        } else {
            Ok(String::new())
        };

        if rbus_ep == 0 {
            return emit_failure("config", "missing_rbus_ep", 1);
        }

        let raw_args = match raw_args {
            Ok(args) => args,
            Err(reason) => {
                let _ = Endpoint::from_bootstrap(rbus_ep).close();
                return emit_failure("config", reason, 1);
            }
        };

        let config = match InspectorConfig::parse(&raw_args) {
            Ok(cfg) => cfg,
            Err(reason) => {
                let _ = Endpoint::from_bootstrap(rbus_ep).close();
                return emit_failure("config", reason, 1);
            }
        };

        let Ok(client) = RBusClient::connect(rbus_ep) else {
            return emit_failure("config", "rbus_connect_failed", 1);
        };

        let mut bus = GuestInspectorBus { client };
        let outcome = execute(&config, &mut bus);
        drop(bus);

        match outcome {
            Ok(report) => {
                let line = report.format_line();
                let _ = runtime::console_write(line.as_bytes());
                0
            }
            Err(err) => {
                let line = err.format_line();
                let _ = runtime::console_write(line.as_bytes());
                err.exit_code
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::run;
