// SPDX-License-Identifier: Apache-2.0
//! Standalone Ring-3 Quick Spotlight Launcher (`/bin/launcher.elf`, triggered via `Alt+Space`).
//!
//! Runs with least-privilege read-only `index`/`vfs`/`session` grants and `sys` launch
//! dispatch (`sys.launch_app` / `sys.open_file`) with zero write/delete filesystem access.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod app;
pub mod calc;
pub mod commands;
mod query;
pub mod scene;

use alloc::string::String;

/// Decodes UTF-8 space-separated invocation arguments from the bootstrap argument VMO.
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
        rbus::{CallRequest, CallResponse, RBusClient, RBusError},
        runtime, thread,
        vmo::Vmo,
    };

    use super::decode_arg_vmo;
    use crate::app::{LauncherBus, LauncherConfig, execute};

    struct GuestLauncherBus {
        client: RBusClient,
    }

    impl LauncherBus for GuestLauncherBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            self.client.call(req)
        }

        fn sleep_briefly(&mut self) {
            let ep = self.client.endpoint_token();
            if ep != 0 {
                let _ = runtime::wait_set(&[ep], 1);
            } else {
                thread::yield_now();
            }
        }
    }

    pub fn run(rbus_ep: u64, arg_vmo_handle: u64, arg_len: u64) -> u64 {
        let raw_args = if arg_vmo_handle != 0 {
            let vmo = Vmo::from_handle(arg_vmo_handle);
            let decoded = if arg_len == 0 {
                String::new()
            } else {
                match vmo.map(false) {
                    Ok(mapping) => {
                        let s = decode_arg_vmo(mapping.as_slice(), arg_len).unwrap_or_default();
                        let _ = mapping.unmap();
                        s
                    }
                    Err(_) => String::new(),
                }
            };
            let _ = vmo.close();
            decoded
        } else {
            String::new()
        };

        if rbus_ep == 0 {
            return 1;
        }
        let Ok(client) = RBusClient::connect(rbus_ep) else {
            return 2;
        };
        let cfg = LauncherConfig::parse(&raw_args);
        let mut bus = GuestLauncherBus { client };
        match execute(&mut bus, &cfg) {
            Ok(()) => 0,
            Err(_) => 3,
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::run;
