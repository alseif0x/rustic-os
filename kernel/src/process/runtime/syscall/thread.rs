// SPDX-License-Identifier: Apache-2.0
//! User thread (`30..=35`) and futex (`46..=47`) syscalls.
use super::{
    super::{
        loader,
        record::{Pending, Process, Thread, ThreadState},
    },
    Action,
};
use crate::arch::{
    apic,
    interrupts::{FpuState, Frame},
    memory::Memory,
};
use rustic_abi::{
    thread::{self as abi, Error},
    time::MAX_WAIT_TIMEOUT_NS,
};
use rustic_kernel::process::threads::{canonical_user, valid_entry};

pub(in super::super) fn dispatch(
    number: u64,
    process: &mut Process,
    memory: &mut Memory,
) -> Action {
    let [first, second, third] = process.frame.arguments();
    match number {
        abi::SPAWN => spawn(process, memory, first, second, third),
        abi::EXIT => exit(process, memory, first),
        abi::JOIN => join(process, memory, first, second, third),
        abi::ID => {
            if [first, second, third] != [0; 3] {
                Action::Return(Error::Invalid.code())
            } else {
                Action::Return(process.threads[process.active_thread].tid)
            }
        }
        abi::YIELD => {
            if [first, second, third] != [0; 3] {
                Action::Return(Error::Invalid.code())
            } else {
                Action::Return(0)
            }
        }
        abi::SET_FS => set_fs(process, first, second, third),
        abi::FUTEX_WAIT => futex_wait(process, memory, first, second, third),
        abi::FUTEX_WAKE => futex_wake(process, first, second, third),
        _ => Action::Return(Error::Invalid.code()),
    }
}

fn spawn(
    process: &mut Process,
    memory: &mut Memory,
    entry_rip: u64,
    arg0: u64,
    fs_base: u64,
) -> Action {
    if !valid_entry(entry_rip) || !canonical_user(fs_base) {
        return Action::Return(Error::Address.code());
    }
    if process.threads.len() >= abi::MAX_THREADS_PER_PROCESS || process.next_tid > u64::MAX - 4096 {
        return Action::Return(Error::Full.code());
    }
    let Some(next_tid) = process.next_tid.checked_add(1) else {
        return Action::Return(Error::Full.code());
    };
    let Ok(slot) = process.thread_stacks.allocate() else {
        return Action::Return(Error::Full.code());
    };
    if memory
        .map_user_pages(
            &mut process.space,
            slot.stack_base(),
            slot.stack_pages(),
            true,
        )
        .is_err()
    {
        process
            .thread_stacks
            .release(slot)
            .expect("release stack slot after failed mapping");
        return Action::Return(Error::Full.code());
    }
    let (initial_rsp, resolved_fs) = if fs_base == 0 {
        if let Some(ref tpl) = process.tls_template {
            match loader::init_tls_on_stack(memory, &process.space, slot.initial_rsp(), tpl) {
                Ok(pair) => pair,
                Err(_) => {
                    memory
                        .unmap_user_pages(&mut process.space, slot.stack_base(), slot.stack_pages())
                        .expect("rollback worker stack after failed PT_TLS init");
                    process
                        .thread_stacks
                        .release(slot)
                        .expect("release stack slot after failed PT_TLS init");
                    return Action::Return(Error::Full.code());
                }
            }
        } else {
            (slot.initial_rsp(), 0)
        }
    } else {
        (slot.initial_rsp(), fs_base)
    };
    let tid = process.next_tid;
    process.next_tid = next_tid;
    let frame = Frame::user(entry_rip, initial_rsp, [arg0, 0, 0]);
    process.threads.push(Thread {
        tid,
        frame,
        fpu: FpuState::initial(),
        fs_base: resolved_fs,
        pending: None,
        state: ThreadState::Active,
        stack_slot: Some(slot),
        running_on: None,
        last_cpu: None,
    });
    Action::Return(tid)
}

fn exit(process: &mut Process, memory: &mut Memory, code: u64) -> Action {
    let my_idx = process.active_thread;
    if my_idx == 0 {
        return Action::Exit(code);
    }
    let my_tid = process.threads[my_idx].tid;
    if let Some(joiner_idx) = process
        .threads
        .iter()
        .position(|thread| thread.state == ThreadState::Joining(my_tid))
    {
        process.threads[joiner_idx].state = ThreadState::Active;
        process.threads[joiner_idx].frame.result(code);
        process.switch_thread(joiner_idx);
        reclaim_worker(process, memory, my_idx);
        return Action::Resume;
    }
    process.threads[my_idx].state = ThreadState::Exited(code);
    Action::Resume
}

fn join(
    process: &mut Process,
    memory: &mut Memory,
    target_tid: u64,
    second: u64,
    third: u64,
) -> Action {
    if second != 0 || third != 0 {
        return Action::Return(Error::Invalid.code());
    }
    let caller_idx = process.active_thread;
    let caller_tid = process.threads[caller_idx].tid;
    if target_tid == caller_tid || target_tid == abi::MAIN_TID {
        return Action::Return(Error::Invalid.code());
    }
    let Some(target_idx) = process
        .threads
        .iter()
        .position(|thread| thread.tid == target_tid)
    else {
        return Action::Return(Error::NotFound.code());
    };
    if process
        .threads
        .iter()
        .any(|thread| thread.state == ThreadState::Joining(target_tid))
    {
        return Action::Return(Error::Busy.code());
    }
    match process.threads[target_idx].state {
        ThreadState::Exited(code) => {
            reclaim_worker(process, memory, target_idx);
            Action::Return(code)
        }
        ThreadState::Active | ThreadState::Joining(_) => {
            // Prevent join cycles so a process can never enter a deadlock with no
            // runnable thread and no kernel wait.
            let mut cursor = target_idx;
            while let ThreadState::Joining(next_tid) = process.threads[cursor].state {
                if next_tid == caller_tid {
                    return Action::Return(Error::Invalid.code());
                }
                let Some(next_idx) = process
                    .threads
                    .iter()
                    .position(|thread| thread.tid == next_tid)
                else {
                    break;
                };
                cursor = next_idx;
            }
            process.threads[caller_idx].state = ThreadState::Joining(target_tid);
            Action::Resume
        }
    }
}

fn set_fs(process: &mut Process, fs_base: u64, second: u64, third: u64) -> Action {
    if second != 0 || third != 0 {
        return Action::Return(Error::Invalid.code());
    }
    if !canonical_user(fs_base) {
        return Action::Return(Error::Address.code());
    }
    process.threads[process.active_thread].fs_base = fs_base;
    Action::Return(0)
}

fn futex_wait(
    process: &mut Process,
    memory: &Memory,
    addr: u64,
    expected: u64,
    timeout_ns: u64,
) -> Action {
    if !abi::valid_futex_addr(addr) {
        return Action::Return(Error::Address.code());
    }
    let Ok(expected_u32) = u32::try_from(expected) else {
        return Action::Return(Error::Invalid.code());
    };
    if timeout_ns > MAX_WAIT_TIMEOUT_NS {
        return Action::Return(Error::Size.code());
    }
    let mut raw = [0u8; 4];
    if memory
        .copy_from_user(&process.space, addr, &mut raw)
        .is_err()
    {
        return Action::Return(Error::Address.code());
    }
    if u32::from_le_bytes(raw) != expected_u32 {
        return Action::Return(Error::Busy.code());
    }
    let deadline_ns = (timeout_ns > 0).then(|| apic::monotonic_ns().saturating_add(timeout_ns));
    Action::Block(Pending::Futex { addr, deadline_ns })
}

fn futex_wake(process: &mut Process, addr: u64, max_wake: u64, reserved: u64) -> Action {
    if reserved != 0 {
        return Action::Return(Error::Invalid.code());
    }
    if !abi::valid_futex_addr(addr) {
        return Action::Return(Error::Address.code());
    }
    if max_wake == 0 {
        return Action::Return(0);
    }
    let mut woken = 0u64;
    let active = process.active_thread;
    for (index, thread) in process.threads.iter_mut().enumerate() {
        if index == active || thread.state != ThreadState::Active {
            continue;
        }
        if matches!(thread.pending, Some(Pending::Futex { addr: waiter_addr, .. }) if waiter_addr == addr)
        {
            thread.pending = None;
            thread.frame.result(0);
            woken += 1;
            if woken >= max_wake {
                break;
            }
        }
    }
    Action::Return(woken)
}

fn reclaim_worker(process: &mut Process, memory: &mut Memory, index: usize) {
    let removed = process.remove_thread(index);
    let slot = removed.stack_slot.expect("worker thread owns stack slot");
    memory
        .unmap_user_pages(&mut process.space, slot.stack_base(), slot.stack_pages())
        .expect("unmap reclaimed worker thread stack");
    process
        .thread_stacks
        .release(slot)
        .expect("release reclaimed worker stack slot");
}
