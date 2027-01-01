// SPDX-License-Identifier: Apache-2.0
//! Standalone disk-resident process-per-tab isolated browser (`/bin/browser-tab.elf`).
//!
//! Runs strictly inside kernel-authenticated `ADR-0002` `RBus` grants with ZERO
//! direct VFS, device, or raw network capabilities — holding only an unprivileged
//! `RBusClient` channel to fetch HTTPS pages/images via `net.*` and publish its
//! semantic DOM tree and display list to the Ring-3 compositor via `ui.*`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod tab;
pub use tab::build_preview_scene;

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
    use super::decode_arg_vmo;
    use crate::tab::{TabBus, TabConfig, TabFailure, execute};
    use rustic_sdk::{
        ipc::Endpoint,
        rbus::{CallRequest, CallResponse, RBusClient, RBusError},
        runtime, thread,
        vmo::Vmo,
    };

    const IDLE_POLL_SLEEP_TICKS: u64 = 1;

    struct GuestTabBus {
        client: RBusClient,
    }

    impl TabBus for GuestTabBus {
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
        let failure = TabFailure {
            stage,
            reason: alloc::string::String::from(reason),
            exit_code: code,
        };
        let line = failure.format_line();
        // Background tabs do not own the serial console; ignore console write denial cleanly.
        let _ = runtime::console_write(line.as_bytes());
        code
    }

    /// Guest entry point invoked with `(rbus_ep, arg_vmo_handle, arg_len)`.
    pub fn run(rbus_ep: u64, arg_vmo_handle: u64, arg_len: u64) -> u64 {
        let arg_string = if arg_vmo_handle != 0 {
            let vmo = Vmo::from_handle(arg_vmo_handle);
            let mapped = vmo.map(false);
            let decoded = match mapped {
                Ok(mapping) => {
                    let res = decode_arg_vmo(mapping.as_slice(), arg_len);
                    let _ = mapping.unmap();
                    res
                }
                Err(_) => None,
            };
            let _ = vmo.close();
            decoded
        } else {
            None
        };

        if rbus_ep == 0 {
            return emit_failure("config", "missing_rbus_ep", 1);
        }

        let Some(raw_args) = arg_string else {
            let _ = Endpoint::from_bootstrap(rbus_ep).close();
            return emit_failure("config", "missing_args", 1);
        };

        let config = match TabConfig::parse(&raw_args) {
            Ok(cfg) => cfg,
            Err(reason) => {
                let _ = Endpoint::from_bootstrap(rbus_ep).close();
                return emit_failure("config", reason, 1);
            }
        };

        let Ok(client) = RBusClient::connect(rbus_ep) else {
            return emit_failure("config", "rbus_connect_failed", 1);
        };

        let mut bus = GuestTabBus { client };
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
        let buf = b"  url=https://fixture.rustic.test:8443/w1 mode=once  ";
        assert_eq!(
            decode_arg_vmo(buf, buf.len() as u64).as_deref(),
            Some("url=https://fixture.rustic.test:8443/w1 mode=once")
        );
        assert_eq!(decode_arg_vmo(buf, 0), None);
        assert_eq!(decode_arg_vmo(buf, (buf.len() + 1) as u64), None);
        assert_eq!(decode_arg_vmo(b"url=bad\x00x", 9), None);
        assert_eq!(decode_arg_vmo(b"   ", 3), None);
    }
}
