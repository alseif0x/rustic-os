// SPDX-License-Identifier: Apache-2.0
pub(super) mod block;
pub(super) mod hw;
pub(super) mod ipc;
pub(super) mod memory;
pub(super) mod thread;
pub(super) mod time;
pub(super) mod vm;
pub(super) mod vmo;
use super::record::Process;
use crate::arch::memory::Memory;
use rustic_kernel::{
    acpi::McfgEntry, hw::HwTable, ipc::Broker, memory::vmo::VmoTable, process::abi, vm::VmTable,
};

pub(super) enum Action {
    Resume,
    Return(u64),
    Exit(u64),
    Block(super::record::Pending),
}
#[allow(clippy::too_many_arguments)]
pub(super) fn dispatch(
    process: &mut Process,
    broker: &mut Broker,
    block_service: &mut super::block::Service,
    vmos: &mut VmoTable,
    hw: &mut HwTable,
    vms: &mut VmTable,
    mcfg: &[McfgEntry],
    owner: u64,
    memory: &mut Memory,
) -> Action {
    process.calls = process.calls.saturating_add(1);
    let (number, argument) = process.frame.call();
    let result = match number {
        abi::QUERY => abi::VERSION,
        abi::GET_PID => owner,
        abi::EXIT => return Action::Exit(argument),
        abi::REPORT if process.reports < 8 => {
            process.reports += 1;
            process.last_report = argument;
            0
        }
        abi::REPORT => abi::QUOTA,
        4..=8 => return ipc::dispatch(number, process, broker, owner, memory),
        9..=14 => return block::dispatch(number, process, block_service, owner, memory),
        21..=23 | 58 => return memory::dispatch(number, process, owner, vmos, memory),
        24..=29 => {
            return Action::Return(vmo::dispatch(
                number,
                process.frame.arguments(),
                owner,
                process.heap.used(),
                &mut process.space,
                broker,
                vmos,
                memory,
            ));
        }
        30..=35 | 46..=47 => return thread::dispatch(number, process, memory),
        36..=43 | 48..=51 => {
            return Action::Return(hw::dispatch(number, process, owner, hw, mcfg, memory));
        }
        44..=45 => return time::dispatch(number, process),
        52..=57 | 59 => {
            return Action::Return(vm::dispatch(number, process, owner, vmos, hw, vms, memory));
        }
        _ => abi::NOT_SUPPORTED,
    };
    Action::Return(result)
}
