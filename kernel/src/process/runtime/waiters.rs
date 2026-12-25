// SPDX-License-Identifier: Apache-2.0
//! Readiness dispatch for typed IPC and block waits, outside interrupt context.
use super::{manager::Manager, record::Process};
use crate::arch::apic;
use rustic_abi::ipc::Error;
use rustic_kernel::{
    hw::HwTable,
    ipc::Broker,
    process::lifecycle::{CAPACITY, State, Table},
};

pub(super) fn refresh_waiters_parts(
    table: &mut Table,
    processes: &mut [Option<Process>],
    session: &super::native::Session,
    broker: &Broker,
    block: &super::block::Service,
    hw: &HwTable,
) -> bool {
    let mut woke_any = false;
    for (slot, proc_slot) in processes.iter_mut().enumerate().take(CAPACITY) {
        let Some(pid) = table.pid_at(slot) else {
            continue;
        };
        if table.state(pid).unwrap() != State::Blocked {
            continue;
        }
        let process = proc_slot.as_mut().unwrap();
        if process.running_threads > 0 {
            continue;
        }
        let Some(pending) = process.pending else {
            continue;
        };
        let result = match pending {
            super::record::Pending::Console => {
                if session.console != pid.0 {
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
                let Some(value) =
                    super::native::wait::readiness(broker, hw, pid.0, &handles[..count], deadline)
                else {
                    continue;
                };
                value
            }
            super::record::Pending::Ipc(handle) => match broker.peek(pid.0, handle) {
                Ok(_) => 0,
                Err(Error::WouldBlock) => continue,
                Err(error) => error.code(),
            },
            super::record::Pending::Block { handle, id } => {
                match block.broker.wait(pid.0, handle, id) {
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
        table.wake(pid).unwrap();
        woke_any = true;
    }
    woke_any
}

impl Manager {
    pub(super) fn refresh_waiters(&mut self) -> bool {
        refresh_waiters_parts(
            &mut self.table,
            &mut self.processes,
            &self.session,
            &self.broker,
            &self.block,
            &self.hw,
        )
    }
}
