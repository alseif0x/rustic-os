// SPDX-License-Identifier: Apache-2.0
//! Standalone disk-resident Ring-3 graphical file manager and `RusticFS` CoW
//! snapshot manager (`/bin/files.elf`).
//!
//! Runs strictly inside kernel-authenticated `ADR-0002` `RBus` grants with ZERO
//! `CAP_DEVICE` and ZERO direct VFS endpoint — holding only an unprivileged
//! `RBusClient` channel to render its split-pane window over `ui.*`, inspect
//! directories/files over `vfs.*`, and create/roll back CoW snapshots over `snap.*`.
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

    use rustic_sdk::{
        ipc::Endpoint,
        rbus::{CallRequest, CallResponse, RBusClient, RBusError},
        runtime, thread,
        vmo::Vmo,
    };

    use super::decode_arg_vmo;
    use crate::app::{FilesBus, FilesConfig, FilesFailure, execute};

    const IDLE_POLL_SLEEP_TICKS: u64 = 3;

    struct GuestFilesBus {
        client: RBusClient,
    }

    impl FilesBus for GuestFilesBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            self.client.call(req)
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
        let failure = FilesFailure {
            stage,
            reason: String::from(reason),
            exit_code: code,
        };
        let line = failure.format_line();
        // Background GUI apps do not own the serial console; ignore console write denial cleanly.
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

        let config = match FilesConfig::parse(&raw_args) {
            Ok(cfg) => cfg,
            Err(reason) => {
                let _ = Endpoint::from_bootstrap(rbus_ep).close();
                return emit_failure("config", reason, 1);
            }
        };

        let Ok(client) = RBusClient::connect(rbus_ep) else {
            return emit_failure("config", "rbus_connect_failed", 1);
        };

        let mut bus = GuestFilesBus { client };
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_arg_vmo_trims_utf8_and_rejects_invalid_bounds() {
        let buf = b"  path=/work win_x=120 win_y=64 max_events=0  ";
        assert_eq!(
            decode_arg_vmo(buf, buf.len() as u64).as_deref(),
            Some("path=/work win_x=120 win_y=64 max_events=0")
        );
        assert_eq!(decode_arg_vmo(buf, 0), None);
        assert_eq!(decode_arg_vmo(buf, (buf.len() + 1) as u64), None);
        assert_eq!(decode_arg_vmo(b"path=/bad\x00x", 11), None);
        assert_eq!(decode_arg_vmo(b"   ", 3), None);
    }
}
