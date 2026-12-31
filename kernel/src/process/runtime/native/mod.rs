// SPDX-License-Identifier: Apache-2.0
//! Boot capability root and bounded runtime mechanisms. No filesystem/session policy.
pub(in super::super) mod catalog;
pub(super) mod console;
pub(super) mod control;
mod session;
pub(super) mod wait;

use super::{manager::Manager, record::Process, smp_sched, syscall::Action};
use crate::arch::{interrupts, memory::Memory, pcie};
use alloc::vec::Vec;
use rustic_kernel::{acpi::McfgEntry, hw::FramebufferDesc};
pub(super) use session::{Session, ShutdownMode};

#[allow(clippy::too_many_arguments)]
pub(super) fn dispatch(
    number: u64,
    process: &mut Process,
    broker: &rustic_kernel::ipc::Broker,
    hw: &rustic_kernel::hw::HwTable,
    owner: u64,
    console: u64,
    memory: &mut Memory,
) -> Action {
    use rustic_abi::runtime::*;
    match number {
        CLOCK if process.frame.arguments() == [0; 3] => Action::Return(interrupts::ticks()),
        WAIT_SET => wait::dispatch(process, broker, hw, owner, memory),
        CONSOLE_WRITE | CONSOLE_READ | CONSOLE_WAIT => {
            console::dispatch(number, process, owner, console, memory)
        }
        _ => Action::Return(Error::Invalid.code()),
    }
}

pub(crate) fn run(
    memory: &mut Memory,
    _interrupts: &mut interrupts::Controller,
    mcfg: Vec<McfgEntry>,
    framebuffer: Option<FramebufferDesc>,
    live_rootfs: Option<(u64, u64)>,
) -> ! {
    // Enumerate PCIe devices before recording `before` so permanent ECAM bus
    // mappings in PML4 slot 480 do not pollute session frame accounting.
    let pci_devices = pcie::enumerate(memory, &mcfg);
    let before = memory.free_frames();
    let kheap_cap_before = memory.kernel_heap_stats().capacity;
    let mut manager = Manager::new();
    manager.attach_pci(pci_devices, mcfg);
    manager.attach_framebuffer(framebuffer);
    manager.attach_ramdisk(live_rootfs);
    let pid = catalog::launch(&mut manager, memory, rustic_abi::runtime::SUPERVISOR)
        .expect("supervisor executable");
    manager.session.supervisor = pid.0;
    manager.bootstrap(pid, [0, 0, 0]);
    let smp_stats = smp_sched::run_until(&mut manager, memory, |mgr| {
        if mgr.session.shutdown.is_some() {
            return true;
        }
        if matches!(
            mgr.state(pid),
            Ok(rustic_kernel::process::lifecycle::State::Exited(_))
        ) {
            panic!("native supervisor exited: {:?}", mgr.state(pid));
        }
        false
    });
    for slot in 0..rustic_kernel::process::lifecycle::CAPACITY {
        if let Some(pid) = manager.table.pid_at(slot) {
            if !matches!(
                manager.state(pid),
                Ok(rustic_kernel::process::lifecycle::State::Exited(_))
            ) {
                manager.kill(pid).unwrap();
            }
            manager.wait(memory, pid).unwrap();
        }
    }
    assert_eq!(manager.broker.counts(), (0, 0));
    assert_eq!(manager.block.broker.counts(), (0, 0));
    assert_eq!(manager.hw.live_counts(), (0, 0, 0));
    assert_eq!(manager.vmos.live_counts(), (0, 0, 0));
    assert_eq!(manager.text_cache.live_counts(), (0, 0));
    assert!(manager.processes.iter().all(Option::is_none));
    let kheap_grown_frames = memory
        .kernel_heap_stats()
        .capacity
        .saturating_sub(kheap_cap_before)
        / rustic_kernel::memory::PAGE_SIZE as usize;
    let expected_free = before.saturating_sub(kheap_grown_frames);
    assert_eq!(memory.free_frames(), expected_free);
    use core::fmt::Write;
    if let Some(mut serial) = crate::arch::Serial::take() {
        writeln!(
            serial,
            "RUSTIC SHELL stopped=1 reclaimed=1 cpus={} bsp_slices={} ap_slices={} free_before={before} free_after={}",
            smp_stats.online_cpus,
            smp_stats.bsp_slices,
            smp_stats.ap_slices,
            memory.free_frames()
        )
        .unwrap();
        writeln!(
            serial,
            "RUSTIC SUCCESS component=boot build={}",
            crate::diagnostic::BUILD
        )
        .unwrap();
        serial.flush();
    }
    match manager.session.shutdown.unwrap_or(ShutdownMode::TestExit) {
        ShutdownMode::TestExit => crate::arch::test_exit(0x10),
        ShutdownMode::PowerOff => crate::arch::power::power_off(),
        ShutdownMode::Reboot => crate::arch::power::reboot(),
    }
}
