// SPDX-License-Identifier: Apache-2.0
//! Readiness dispatch for typed IPC and block waits, outside interrupt context.
use super::manager::Manager;
use crate::arch::apic;
use rustic_abi::ipc::Error;
use rustic_kernel::process::lifecycle::{CAPACITY, State};

impl Manager {
    pub(super) fn refresh_waiters(&mut self) {
        for slot in 0..CAPACITY {
            let Some(pid) = self.table.pid_at(slot) else {
                continue;
            };
            if self.table.state(pid).unwrap() != State::Blocked {
                continue;
            }
            let process = self.processes[slot].as_mut().unwrap();
            if process.running_threads > 0 {
                continue;
            }
            let Some(pending) = process.pending else {
                continue;
            };
            let result = match pending {
                super::record::Pending::Console => {
                    if self.session.console != pid.0 {
                        rustic_abi::runtime::Error::Denied.code()
                    } else if super::native::console::readiness() {
                        0
                    } else {
                        continue;
                    }
                }
                super::record::Pending::Any {
                    handles,
                    count,
                    deadline,
                } => {
                    let Some(value) = super::native::wait::readiness(
                        &self.broker,
                        &self.hw,
                        pid.0,
                        &handles[..count],
                        deadline,
                    ) else {
                        continue;
                    };
                    value
                }
                super::record::Pending::Ipc(handle) => match self.broker.peek(pid.0, handle) {
                    Ok(_) => 0,
                    Err(Error::WouldBlock) => continue,
                    Err(error) => error.code(),
                },
                super::record::Pending::Block { handle, id } => {
                    match self.block.broker.wait(pid.0, handle, id) {
                        Ok(()) => 0,
                        Err(rustic_abi::block::Error::WouldBlock) => continue,
                        Err(error) => error.code(),
                    }
                }
                super::record::Pending::Futex { deadline_ns, .. } => {
                    let Some(deadline) = deadline_ns else {
                        continue;
                    };
                    if apic::monotonic_ns() >= deadline {
                        rustic_abi::runtime::Error::WouldBlock.code()
                    } else {
                        continue;
                    }
                }
            };
            process.pending = None;
            process.frame.result(result);
            self.table.wake(pid).unwrap();
        }
    }
}
