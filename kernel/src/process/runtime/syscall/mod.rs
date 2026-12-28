// SPDX-License-Identifier: Apache-2.0
pub(super) mod block;
pub(super) mod hw;
pub(super) mod ipc;
pub(super) mod memory;
pub(super) mod thread;
pub(super) mod time;
pub(super) mod vm;
pub(super) mod vmo;
use super::record::{Process, SyscallTrap};
use crate::arch::memory::Memory;
use rustic_kernel::{
    acpi::McfgEntry, hw::HwTable, ipc::Broker, memory::vmo::VmoTable, process::abi, vm::VmTable,
};

// Carries inline `Copy` `Pending` (32 wait handles) to keep `WAIT_SET` allocation-free.
#[allow(clippy::large_enum_variant)]
pub(super) enum Action {
    Resume,
    Return(u64),
    Exit(u64),
    Block(super::record::Pending),
}
const USER_MIN: u64 = 4096;
const TRAP_STACK_MIN: u64 = 8192;
const USER_LIMIT: u64 = 1u64 << 47;

/// Registers (or clears when all three arguments are zero) this process's one-shot
/// OS-agnostic Ring-3 trap redirector for `0x0F 0x05` (`syscall`) entries.
pub(super) fn set_syscall_trap(process: &mut Process) -> u64 {
    let [handler_rip, ctx_va, trap_stack_top] = process.frame.arguments();
    if handler_rip == 0 && ctx_va == 0 && trap_stack_top == 0 {
        process.syscall_trap = None;
        return 0;
    }
    let valid_rip = (USER_MIN..USER_LIMIT).contains(&handler_rip);
    let valid_ctx = (USER_MIN..USER_LIMIT).contains(&ctx_va)
        && ctx_va
            .checked_add(abi::SYSCALL_TRAP_FRAME_BYTES as u64)
            .is_some_and(|end| end <= USER_LIMIT);
    let valid_stack =
        (TRAP_STACK_MIN..USER_LIMIT).contains(&trap_stack_top) && trap_stack_top.is_multiple_of(16);
    if !valid_rip || !valid_ctx || !valid_stack {
        return rustic_abi::runtime::Error::Invalid.code();
    }
    process.syscall_trap = Some(SyscallTrap {
        handler_rip,
        ctx_va,
        trap_stack_top,
    });
    0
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
    is_supervisor: bool,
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
        abi::SET_SYSCALL_TRAP => set_syscall_trap(process),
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
        36..=43 | 48..=51 | 61..=62 | 64 => {
            return Action::Return(hw::dispatch(
                number,
                process,
                owner,
                is_supervisor,
                hw,
                mcfg,
                memory,
            ));
        }
        44..=45 => return time::dispatch(number, process),
        52..=57 | 59 | 63 => {
            return Action::Return(vm::dispatch(number, process, owner, vmos, hw, vms, memory));
        }
        _ => abi::NOT_SUPPORTED,
    };
    Action::Return(result)
}
