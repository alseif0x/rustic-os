// SPDX-License-Identifier: Apache-2.0
//! Standalone Ring-3 OpenSSH-compatible SSHv2 server daemon (`/bin/sshd.elf`, `M88`).
//!
//! Runs completely unprivileged under explicit `ADR-0002` `RBus` capability grants:
//! - Passive IPv4 TCP listening via `net.tcp_*` (`service:net_listen`)
//! - Host key persistence in `/etc/ssh/host_ed25519.key`
//! - Dynamic `ssh-ed25519` authorized keys via `ssh.list_keys` and admin password
//!   verification via `session.verify_admin`
//! - Remote `exec` and interactive line-buffered `shell` command execution over `RBus`
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod daemon;
pub mod exec;
pub mod exec_hw;
pub mod exec_net;
pub mod exec_ota;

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

/// Parses `port=<1..=65535>` from space-separated daemon arguments (defaults to `22`).
pub fn parse_port_arg(raw_args: &str) -> u16 {
    for token in raw_args.split_whitespace() {
        if let Some(val) = token.strip_prefix("port=")
            && let Ok(port) = val.parse::<u16>()
            && port != 0
        {
            return port;
        }
    }
    daemon::DEFAULT_SSH_PORT
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use alloc::string::String;
    use rustic_sdk::{
        process,
        rbus::{CallRequest, CallResponse, RBusClient, RBusError},
        runtime, thread,
        vmo::Vmo,
    };

    use super::{decode_arg_vmo, parse_port_arg};
    use crate::daemon::{SshBus, run_daemon};

    struct GuestSshBus {
        client: RBusClient,
        pid: u64,
    }

    impl SshBus for GuestSshBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            self.client.call(req)
        }

        fn is_closed(&self) -> bool {
            self.client.is_closed()
        }

        fn clock_ticks(&self) -> u64 {
            runtime::clock()
        }

        fn my_pid(&self) -> u64 {
            self.pid
        }

        fn entropy_hint(&self) -> u64 {
            let stack_marker = 0x5353_4844_u64;
            let stack_addr = (&stack_marker as *const u64) as usize as u64;
            let mono_ns = runtime::time_monotonic_ns();
            stack_addr ^ mono_ns.rotate_left(17)
        }

        fn sleep_tick(&mut self) {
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
        let pid = process::id().unwrap_or(0);
        let port = parse_port_arg(&raw_args);
        let mut bus = GuestSshBus { client, pid };
        match run_daemon(&mut bus, port) {
            Ok(()) => 0,
            Err(_) => 3,
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::run;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_port_arg_and_decodes_vmo() {
        assert_eq!(parse_port_arg(""), 22);
        assert_eq!(parse_port_arg("port=2222"), 2222);
        assert_eq!(parse_port_arg("foo=bar port=2022 baz=1"), 2022);
        assert_eq!(parse_port_arg("port=0"), 22);
        assert_eq!(parse_port_arg("port=99999"), 22);
        assert_eq!(
            decode_arg_vmo(b"port=2222\0\0", 9).as_deref(),
            Some("port=2222")
        );
        assert_eq!(decode_arg_vmo(b"bad\x01arg", 7), None);
        assert_eq!(decode_arg_vmo(b"", 0), None);
    }
}
