// SPDX-License-Identifier: Apache-2.0
mod block_ring3;
mod execution;
mod faults;
mod hardware;
mod ipc;
mod loading;
mod nvme;
mod pie_tls;
mod sdk;
mod smp_sched;
mod vfs;
use super::{Error, manager::Manager};
use crate::arch::{Serial, memory::Memory};
pub(crate) use block_ring3::verify as verify_block_ring3;
use core::fmt::Write;
pub(crate) use hardware::verify as verify_hardware;
pub(crate) use nvme::verify as verify_nvme;
use rustic_kernel::process::lifecycle::{CAPACITY, Exit, Pid, State};
pub(crate) use vfs::verify as verify_vfs;

core::arch::global_asm!(include_str!("../fixture.S"));
unsafe extern "C" {
    static rustic_user_elf: u8;
    static rustic_user_elf_end: u8;
    static rustic_victim_elf: u8;
    static rustic_victim_elf_end: u8;
    static rustic_pie_tls_elf: u8;
    static rustic_pie_tls_elf_end: u8;
}

fn pie_tls_image() -> &'static [u8] {
    let start = &raw const rustic_pie_tls_elf;
    let end = &raw const rustic_pie_tls_elf_end;
    // SAFETY: Assembly emits contiguous immutable ELF bytes in resident rodata;
    // end belongs to that same object and survives every CR3 switch.
    unsafe { core::slice::from_raw_parts(start, end as usize - start as usize) }
}

fn image(victim: bool) -> &'static [u8] {
    let (start, end) = if victim {
        (
            &raw const rustic_victim_elf,
            &raw const rustic_victim_elf_end,
        )
    } else {
        (&raw const rustic_user_elf, &raw const rustic_user_elf_end)
    };
    // SAFETY: Assembly emits contiguous immutable ELF bytes in resident rodata;
    // end belongs to that same object, both symbols survive every CR3 switch.
    unsafe { core::slice::from_raw_parts(start, end as usize - start as usize) }
}

fn drive(manager: &mut Manager, memory: &mut Memory, pid: Pid) {
    for _ in 0..128 {
        if matches!(manager.state(pid).unwrap(), State::Exited(_)) {
            return;
        }
        assert!(manager.step(memory).unwrap().is_some());
    }
    panic!("process failed to terminate within event budget");
}

pub(crate) fn verify(memory: &mut Memory) {
    let before = memory.free_frames();
    let mut manager = Manager::new();
    let peak_frames = loading::verify(&mut manager, memory);
    let preemptions = execution::verify(&mut manager, memory);
    let faults = faults::verify(&mut manager, memory);
    ipc::verify(&mut manager, memory);
    sdk::verify(&mut manager, memory);
    smp_sched::verify(&mut manager, memory);
    pie_tls::verify(&mut manager, memory);
    assert_eq!(manager.text_cache.live_counts(), (0, 0));
    assert_eq!(memory.free_frames(), before);
    let mut serial = Serial::take().expect("process diagnostic owner");
    writeln!(
        serial,
        "RUSTIC PROCESS_MEMORY slots={} peak_frames={peak_frames} metadata_bytes={} entry_stack_bytes=20480 oom_cases=3",
        CAPACITY,
        core::mem::size_of::<Manager>()
    )
    .unwrap();
    writeln!(
        serial,
        "RUSTIC PROCESS verified=1 ring=3 elf=1 syscall=1 fpu=1 preemptions={preemptions} isolated_faults={faults} repeats=16 reclaimed=1 abi=65536 free_before={before} free_after={}",
        memory.free_frames()
    )
    .unwrap();
    serial.flush();
}
