// SPDX-License-Identifier: Apache-2.0
//! Lean v2 interactive serial shell.
#![no_std]
#![forbid(unsafe_code)]

pub mod commands;
pub mod io;
pub mod parser;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod session {
    use crate::{
        commands::{self, ClientError, SupervisorClient},
        io::{LineEditor, LineEvent, SerialConsole},
        parser,
    };
    use core::fmt::Write;
    use rustic_sdk::{abi::supervisor, rpc::Rpc};

    const BANNER: &str = "RusticOS v2 shell\nType 'help' for commands.\n";
    const PROMPT: &str = "rustic> ";

    struct RpcSupervisor {
        rpc: Rpc,
    }

    impl SupervisorClient for RpcSupervisor {
        fn info(&mut self) -> Result<[u64; 8], ClientError> {
            let reply = self
                .rpc
                .words([supervisor::INFO, 0, 0, 0, 0, 0, 0, 0])
                .map_err(|_| ClientError)?;
            if reply[0] == supervisor::OK {
                Ok(reply)
            } else {
                Err(ClientError)
            }
        }

        fn process(&mut self, slot: u64) -> Result<[u64; 8], ClientError> {
            let reply = self
                .rpc
                .words([supervisor::PROCESS, slot, 0, 0, 0, 0, 0, 0])
                .map_err(|_| ClientError)?;
            if reply[0] == supervisor::OK {
                Ok(reply)
            } else {
                Err(ClientError)
            }
        }

        fn request_exit(&mut self) -> Result<(), ClientError> {
            let reply = self
                .rpc
                .words([supervisor::EXIT, 0, 0, 0, 0, 0, 0, 0])
                .map_err(|_| ClientError)?;
            if reply[0] == supervisor::OK {
                Ok(())
            } else {
                Err(ClientError)
            }
        }
    }

    pub fn run(control: u64, supervisor_pid: u64) -> u64 {
        let mut console = SerialConsole::new();
        let mut sup = RpcSupervisor {
            rpc: Rpc::new(control, supervisor_pid),
        };
        let mut editor = LineEditor::new();
        let _ = write!(console, "{BANNER}{PROMPT}");

        loop {
            let Some(byte) = console.read_byte() else {
                return 1;
            };
            match editor.feed(byte) {
                LineEvent::Ignore => {}
                LineEvent::Echo(ch) => console.write_bytes(&[ch]),
                LineEvent::Backspace => console.write_bytes(b"\x08 \x08"),
                LineEvent::Submit => {
                    console.write_bytes(b"\r\n");
                    let should_exit =
                        commands::execute(parser::parse(editor.as_str()), &mut console, &mut sup);
                    editor.clear();
                    if should_exit {
                        return 0;
                    }
                    let _ = write!(console, "{PROMPT}");
                }
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use session::run;
