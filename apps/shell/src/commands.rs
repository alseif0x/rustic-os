// SPDX-License-Identifier: Apache-2.0
//! Command execution over a typed supervisor client and output writer.
use crate::parser::Command;
use core::fmt::Write;
use rustic_sdk::abi::{runtime, supervisor};

/// Failure returned by a supervisor IPC query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientError;

/// Minimal supervisor IPC operations needed by shell commands.
pub trait SupervisorClient {
    fn info(&mut self) -> Result<[u64; 8], ClientError>;
    fn process(&mut self, slot: u64) -> Result<[u64; 8], ClientError>;
    fn request_exit(&mut self) -> Result<(), ClientError>;
}

/// Execute one parsed command. Returns `true` when the shell should exit.
pub fn execute(
    command: Command<'_>,
    out: &mut impl Write,
    sup: &mut impl SupervisorClient,
) -> bool {
    match command {
        Command::Empty => false,
        Command::Help => {
            let _ = writeln!(out, "Commands:");
            let _ = writeln!(out, "  help         Show available commands");
            let _ = writeln!(out, "  echo <text>  Echo text back to the console");
            let _ = writeln!(out, "  ps           List active processes");
            let _ = writeln!(
                out,
                "  mem          Show free physical frames and heap pages"
            );
            let _ = writeln!(out, "  uptime       Show kernel ticks since boot");
            let _ = writeln!(out, "  exit         Shut down cleanly");
            false
        }
        Command::Echo(text) => {
            let _ = writeln!(out, "{text}");
            false
        }
        Command::Uptime => {
            match sup.info() {
                Ok(info) => {
                    let _ = writeln!(out, "uptime: {} ticks", info[1]);
                }
                Err(ClientError) => {
                    let _ = writeln!(out, "error: supervisor info unavailable");
                }
            }
            false
        }
        Command::Mem => {
            match sup.info() {
                Ok(info) => {
                    let _ = writeln!(
                        out,
                        "free_frames={} heap_pages={} ipc_channels={}",
                        info[2], info[6], info[5]
                    );
                }
                Err(ClientError) => {
                    let _ = writeln!(out, "error: supervisor info unavailable");
                }
            }
            false
        }
        Command::Ps => {
            match sup.info() {
                Ok(info) => {
                    let capacity = info[3].min(64);
                    let _ = writeln!(out, "PID  STATE    PREEMPT  PROGRAM");
                    for slot in 0..capacity {
                        let Ok(entry) = sup.process(slot) else {
                            continue;
                        };
                        let pid = entry[1];
                        if pid == 0 {
                            continue;
                        }
                        let _ = writeln!(
                            out,
                            "{:<4} {:<8} {:<8} {}",
                            pid,
                            state_name(entry[2]),
                            entry[5],
                            program_name(entry[7])
                        );
                    }
                }
                Err(ClientError) => {
                    let _ = writeln!(out, "error: supervisor process list unavailable");
                }
            }
            false
        }
        Command::Exit => {
            if sup.request_exit().is_ok() {
                let _ = writeln!(out, "shutting down...");
                true
            } else {
                let _ = writeln!(out, "error: shutdown refused");
                false
            }
        }
        Command::Unknown(text) => {
            let _ = writeln!(out, "unknown command: {text} (try 'help')");
            false
        }
    }
}

fn state_name(state: u64) -> &'static str {
    match state {
        supervisor::STATE_DORMANT => "dormant",
        supervisor::STATE_READY => "ready",
        supervisor::STATE_RUNNING => "running",
        supervisor::STATE_BLOCKED => "blocked",
        supervisor::STATE_EXITED => "exited",
        _ => "unknown",
    }
}

fn program_name(program: u64) -> &'static str {
    match program {
        runtime::SUPERVISOR => "supervisor",
        runtime::SHELL => "shell",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Buf {
        data: [u8; 512],
        len: usize,
    }

    impl Buf {
        fn new() -> Self {
            Self {
                data: [0; 512],
                len: 0,
            }
        }

        fn as_str(&self) -> &str {
            core::str::from_utf8(&self.data[..self.len]).unwrap()
        }
    }

    impl Write for Buf {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let bytes = s.as_bytes();
            let take = bytes.len().min(self.data.len() - self.len);
            self.data[self.len..self.len + take].copy_from_slice(&bytes[..take]);
            self.len += take;
            Ok(())
        }
    }

    struct FakeSup {
        exited: bool,
    }

    impl SupervisorClient for FakeSup {
        fn info(&mut self) -> Result<[u64; 8], ClientError> {
            Ok([supervisor::OK, 123, 4096, 4, 2, 1, 0, 0])
        }

        fn process(&mut self, slot: u64) -> Result<[u64; 8], ClientError> {
            match slot {
                0 => Ok([supervisor::OK, 1, supervisor::STATE_BLOCKED, 0, 0, 5, 0, 0]),
                1 => Ok([supervisor::OK, 2, supervisor::STATE_RUNNING, 0, 0, 2, 1, 1]),
                _ => Ok([supervisor::OK, 0, 0, 0, 0, 0, 0, 0]),
            }
        }

        fn request_exit(&mut self) -> Result<(), ClientError> {
            self.exited = true;
            Ok(())
        }
    }

    #[test]
    fn executes_echo_ps_uptime_mem_and_exit() {
        let mut sup = FakeSup { exited: false };

        let mut out = Buf::new();
        assert!(!execute(Command::Echo("hello-v2"), &mut out, &mut sup));
        assert_eq!(out.as_str(), "hello-v2\n");

        let mut out = Buf::new();
        assert!(!execute(Command::Uptime, &mut out, &mut sup));
        assert_eq!(out.as_str(), "uptime: 123 ticks\n");

        let mut out = Buf::new();
        assert!(!execute(Command::Mem, &mut out, &mut sup));
        assert_eq!(
            out.as_str(),
            "free_frames=4096 heap_pages=0 ipc_channels=1\n"
        );

        let mut out = Buf::new();
        assert!(!execute(Command::Ps, &mut out, &mut sup));
        assert!(out.as_str().contains("supervisor"));
        assert!(out.as_str().contains("shell"));

        let mut out = Buf::new();
        assert!(execute(Command::Exit, &mut out, &mut sup));
        assert!(sup.exited);
        assert!(out.as_str().contains("shutting down"));
    }
}
