// SPDX-License-Identifier: Apache-2.0
//! Standalone Ring-3 Graphical Display Manager & Lock Screen (`/bin/login-gui.elf`).
//!
//! Runs with zero `CAP_DEVICE` authority under `#![forbid(unsafe_code)]`, authenticating
//! user credentials against `/etc/shadow.cfg` over `session.login`, auto-unlocking `/vault`
//! on entry, and preventing lock-screen bypass when dismissed without authentication.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod app;
pub mod scene;
pub mod view;

use alloc::string::String;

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
    use crate::app::{LoginBus, LoginConfig, execute};

    struct GuestBus {
        client: RBusClient,
    }

    impl LoginBus for GuestBus {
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

        fn wall_secs(&self) -> u64 {
            rustic_sdk::time::wall_secs()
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
        let cfg = LoginConfig::parse(&raw_args);
        let mut bus = GuestBus { client };
        match execute(&mut bus, &cfg) {
            Ok(()) => 0,
            Err(_) => 3,
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::run;
