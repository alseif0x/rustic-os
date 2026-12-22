// SPDX-License-Identifier: Apache-2.0
//! Guest lifecycle owner: spawns the shell, serves control requests, and reaps on exit.
use crate::control::{self, ControlError, KernelControl};
use rustic_sdk::{
    Error,
    abi::{ipc, runtime as abi, supervisor},
    ipc::{Endpoint, Message},
    process, runtime,
};

const SHUTDOWN_GRACE_TICKS: u64 = 200;

struct Kernel;

impl KernelControl for Kernel {
    fn info(&mut self) -> Result<[u64; 8], ControlError> {
        runtime::control([abi::INFO, 0, 0, 0, 0, 0, 0, 0]).map_err(|_| ControlError)
    }

    fn process(&mut self, slot: u64) -> Result<[u64; 8], ControlError> {
        runtime::control([abi::PROCESS, slot, 0, 0, 0, 0, 0, 0]).map_err(|_| ControlError)
    }
}

pub fn run() -> u64 {
    let Ok(me) = process::id() else {
        return 1;
    };
    let Ok(spawned) = runtime::control([abi::SPAWN, abi::SHELL, 0, 0, 0, 0, 0, 0]) else {
        return 2;
    };
    let shell_pid = spawned[0];
    let Ok(pair) = runtime::control([abi::CONNECT, me, shell_pid, 0, 0, 0, 0, 0]) else {
        kill_and_reap(shell_pid);
        return 3;
    };
    let (supervisor_token, shell_token) = (pair[0], pair[1]);
    let channel = Endpoint::from_bootstrap(supervisor_token);
    if runtime::control([abi::CONSOLE_GRANT, shell_pid, 0, 0, 0, 0, 0, 0]).is_err()
        || runtime::control([abi::START, shell_pid, shell_token, me, 0, 0, 0, 0]).is_err()
    {
        let _ = runtime::control([abi::CONSOLE_GRANT, 0, 0, 0, 0, 0, 0, 0]);
        let _ = channel.close();
        kill_and_reap(shell_pid);
        return 4;
    }

    serve(shell_pid, &channel);
    shutdown(me, shell_pid, channel);
    0
}

fn serve(shell_pid: u64, channel: &Endpoint) {
    loop {
        match channel.receive() {
            Ok(message) => {
                let response = if message.sender() != shell_pid {
                    control::Response {
                        reply: control::status(supervisor::DENIED),
                        shutdown: false,
                    }
                } else if let Ok(words) = abi::decode(message.payload()) {
                    control::handle(words, &mut Kernel)
                } else {
                    control::Response {
                        reply: control::status(supervisor::INVALID),
                        shutdown: false,
                    }
                };
                let encoded = abi::encode(response.reply);
                if let Ok(reply) = Message::new(message.correlation(), &encoded) {
                    let _ = channel.send(&reply);
                }
                if response.shutdown {
                    break;
                }
            }
            Err(Error::Ipc(ipc::Error::WouldBlock)) => {
                if try_reap(shell_pid) {
                    break;
                }
                if matches!(
                    runtime::wait_set(&[channel.token()], 20),
                    Err(abi::Error::Closed)
                ) {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

fn shutdown(me: u64, shell_pid: u64, channel: Endpoint) {
    let deadline = runtime::clock().saturating_add(SHUTDOWN_GRACE_TICKS);
    while !try_reap(shell_pid) {
        if runtime::clock() >= deadline {
            kill_and_reap(shell_pid);
            break;
        }
        if matches!(
            runtime::wait_set(&[channel.token()], 10),
            Err(abi::Error::Closed)
        ) {
            // Yield so an exiting child finishes kernel exit accounting before reap.
            let _ = runtime::clock();
        }
    }
    let _ = runtime::control([abi::CONSOLE_GRANT, 0, 0, 0, 0, 0, 0, 0]);
    let _ = channel.close();
    reap_remaining(me);
    let _ = runtime::control([abi::SHUTDOWN, 0, 0, 0, 0, 0, 0, 0]);
}

fn try_reap(pid: u64) -> bool {
    match runtime::control([abi::REAP, pid, 0, 0, 0, 0, 0, 0]) {
        Ok(_) | Err(abi::Error::NotFound) => true,
        Err(_) => false,
    }
}

fn kill_and_reap(pid: u64) {
    let _ = runtime::control([abi::KILL, pid, 0, 0, 0, 0, 0, 0]);
    let _ = runtime::control([abi::REAP, pid, 0, 0, 0, 0, 0, 0]);
}

fn reap_remaining(me: u64) {
    let Ok(info) = runtime::control([abi::INFO, 0, 0, 0, 0, 0, 0, 0]) else {
        return;
    };
    let capacity = info[3].min(64);
    for slot in 0..capacity {
        let Ok(proc_info) = runtime::control([abi::PROCESS, slot, 0, 0, 0, 0, 0, 0]) else {
            continue;
        };
        let pid = proc_info[0];
        if pid != 0 && pid != me {
            kill_and_reap(pid);
        }
    }
}
