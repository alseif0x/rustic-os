// SPDX-License-Identifier: Apache-2.0
use super::{
    Error,
    loader::{self, Loaded},
    record::{Pending, Process, Thread, ThreadState},
    syscall::{self, Action},
    text_cache::SharedTextCache,
};
use crate::arch::{
    apic,
    interrupts::{FpuState, Frame, Mask, UserEvent, dispatch as irq_dispatch},
    iommu,
    memory::Memory,
    msr, pcie,
};
use alloc::{vec, vec::Vec};
use rustic_abi::thread::MAIN_TID;
use rustic_kernel::{
    acpi::McfgEntry,
    hw::{FramebufferDesc, HwTable},
    ipc::Broker,
    memory::vmo::VmoTable,
    pci::PciDevice,
    process::{
        heap::Region,
        lifecycle::{CAPACITY, Error as LifecycleError, Exit, Pid, State, Table},
        sched_policy::SchedClassPolicy,
        threads::StackPool,
    },
    vm::VmTable,
};

pub(super) struct Manager {
    pub(super) session: super::native::Session,
    pub(super) table: Table,
    pub(super) processes: Vec<Option<Process>>,
    pub(super) broker: Broker,
    pub(super) block: super::block::Service,
    pub(super) vmos: VmoTable,
    pub(super) hw: HwTable,
    pub(super) vms: VmTable,
    pub(super) mcfg: Vec<McfgEntry>,
    pub(super) text_cache: SharedTextCache,
    pub(super) sched_policy: SchedClassPolicy,
}

impl Manager {
    pub(super) fn new() -> Self {
        Self {
            session: Default::default(),
            table: Table::new(),
            processes: Vec::new(),
            broker: Broker::new(),
            block: super::block::Service::new(),
            vmos: VmoTable::new(),
            hw: HwTable::new(),
            vms: VmTable::new(),
            mcfg: Vec::new(),
            text_cache: SharedTextCache::new(),
            sched_policy: SchedClassPolicy::new(),
        }
    }

    pub(super) fn attach_pci(&mut self, devices: Vec<PciDevice>, mcfg: Vec<McfgEntry>) {
        self.hw.register_devices(devices);
        self.mcfg = mcfg;
    }

    pub(super) fn attach_framebuffer(&mut self, fb: Option<FramebufferDesc>) {
        self.hw.register_framebuffer(fb);
    }

    pub(super) fn attach_ramdisk(&mut self, ramdisk: Option<(u64, u64)>) {
        if let Some((phys_base, sectors)) = ramdisk {
            self.block.attach_ramdisk(phys_base, sectors);
        }
    }

    pub(super) fn grant_device_cap(&mut self, pid: Pid) -> Result<(), Error> {
        if matches!(self.table.state(pid)?, State::Exited(_)) {
            return Err(Error::Process(LifecycleError::AlreadyExited));
        }
        let slot = self.table.slot(pid)?;
        let process = self.processes[slot]
            .as_mut()
            .expect("live slot owns process");
        process.allow_device = true;
        Ok(())
    }

    fn insert_loaded_process(&mut self, slot: usize, loaded: Loaded, args: [u64; 3]) {
        if self.processes.len() <= slot {
            self.processes.resize_with(slot + 1, || None);
        }
        let main_thread = Thread {
            tid: MAIN_TID,
            frame: Frame::default(),
            fpu: FpuState::initial(),
            fs_base: loaded.initial_fs_base,
            pending: None,
            state: ThreadState::Active,
            stack_slot: None,
            running_on: None,
            last_cpu: None,
        };
        self.processes[slot] = Some(Process {
            parent: 0,
            program: 0,
            allow_device: false,
            allow_vm: false,
            sched_class: rustic_abi::runtime::SCHED_CLASS_NORMAL as u8,
            space: loaded.space,
            load_bias: loaded.load_bias,
            stack_top: loaded.stack_top,
            is_pie: loaded.is_pie,
            text_digest: loaded.text_digest,
            shared_ro_ranges: loaded.shared_ro_ranges,
            shared_text_reused: loaded.shared_text_reused,
            demand_faults: 0,
            relocations_applied: loaded.relocations_applied,
            tls_template: loaded.tls_template,
            relro_range: loaded.relro_range,
            heap: Region::new_with_aslr_offset(loaded.heap_offset_pages),
            frame: Frame::user(loaded.entry, loaded.initial_rsp, args),
            pending: None,
            threads: vec![main_thread],
            active_thread: 0,
            thread_cursor: 0,
            thread_stacks: StackPool::new(),
            next_tid: MAIN_TID + 1,
            running_threads: 0,
            quiescing: false,
            preemptions: 0,
            cpu_ticks: 0,
            reports: 0,
            last_report: 0,
            calls: 0,
            syscall_trap: None,
        });
    }

    pub(super) fn create(
        &mut self,
        memory: &mut Memory,
        bytes: &[u8],
        args: [u64; 3],
    ) -> Result<Pid, Error> {
        let (slot, pid) = self.table.create()?;
        let loaded = match loader::load(memory, &mut self.text_cache, bytes) {
            Ok(loaded) => loaded,
            Err(error) => {
                self.table.finish(pid, Exit::Killed)?;
                self.table.reap(pid)?;
                return Err(error);
            }
        };
        self.insert_loaded_process(slot, loaded, args);
        Ok(pid)
    }

    pub(super) fn create_dynamic(
        &mut self,
        memory: &mut Memory,
        app_bytes: &[u8],
        interp_bytes: &[u8],
        args: [u64; 3],
    ) -> Result<Pid, Error> {
        let (slot, pid) = self.table.create()?;
        let loaded =
            match loader::load_dynamic(memory, &mut self.text_cache, app_bytes, interp_bytes) {
                Ok(loaded) => loaded,
                Err(error) => {
                    self.table.finish(pid, Exit::Killed)?;
                    self.table.reap(pid)?;
                    return Err(error);
                }
            };
        self.insert_loaded_process(slot, loaded, args);
        Ok(pid)
    }

    pub(super) fn state(&self, pid: Pid) -> Result<State, Error> {
        Ok(self.table.state(pid)?)
    }

    pub(super) fn process(&self, pid: Pid) -> Result<&Process, Error> {
        Ok(self.processes[self.table.slot(pid)?]
            .as_ref()
            .expect("live slot owns process"))
    }

    /// Wake any blocked parked thread (across `Ready`, `Running`, and `Blocked`
    /// processes) whose kernel wait has become ready, waking the process if it was
    /// blocked. Returns `true` if at least one thread became newly runnable.
    pub(super) fn refresh_thread_waiters(&mut self) -> bool {
        refresh_thread_waiters_parts(
            &mut self.table,
            &mut self.processes,
            &self.session,
            &self.broker,
            &self.block,
            &self.hw,
        )
    }

    /// Execute one event outside IRQ context, then apply lifecycle policy.
    pub(super) fn step(&mut self, memory: &mut Memory) -> Result<Option<Pid>, Error> {
        self.block.tick(memory);
        self.refresh_thread_waiters();
        self.refresh_waiters();
        let Some((slot, pid)) = self.table.schedule()? else {
            return Ok(None);
        };
        let process = self.processes[slot].as_mut().expect("scheduled process");
        let next_thread = process
            .pick_next_ready_thread()
            .expect("scheduled ready process owns a ready thread");
        process.switch_thread(next_thread);
        process.thread_cursor = next_thread;
        let event = run_with_fpu(memory, process);
        let action = match event.vector {
            32..=47 | 64..=95 | 251 | 252 => {
                if event.vector == 32 || event.vector == 252 {
                    process.preemptions += 1;
                    process.cpu_ticks = process.cpu_ticks.saturating_add(1);
                }
                Action::Resume
            }
            128 if process.syscall_trap.is_some() => match dispatch_syscall_trap(process, memory) {
                Ok(()) => Action::Resume,
                Err(exit) => {
                    self.finish(pid, exit)?;
                    return Ok(Some(pid));
                }
            },
            128 if process.frame.call().0 == rustic_abi::runtime::CONTROL => {
                self.control(pid, memory)
            }
            128 if (15..=19).contains(&process.frame.call().0) => super::native::dispatch(
                process.frame.call().0,
                process,
                &self.broker,
                &self.hw,
                pid.0,
                self.session.console,
                memory,
            ),
            128 => syscall::dispatch(
                process,
                &mut self.broker,
                &mut self.block,
                &mut self.vmos,
                &mut self.hw,
                &mut self.vms,
                &self.mcfg,
                pid.0,
                pid.0 != 0 && pid.0 == self.session.supervisor,
                memory,
            ),
            14 if self.try_demand_page(slot, event.error, event.address, memory) => Action::Resume,
            vector => {
                let exit = Exit::Fault {
                    vector,
                    error: event.error,
                    address: if vector == 14 { event.address } else { 0 },
                };
                self.finish(pid, exit)?;
                return Ok(Some(pid));
            }
        };
        let process = self.processes[slot].as_mut().expect("scheduled process");
        match action {
            Action::Exit(code) => {
                self.finish(pid, Exit::Code(code))?;
                return Ok(Some(pid));
            }
            Action::Return(value) => process.frame.result(value),
            Action::Block(handle) => {
                process.pending = Some(handle);
            }
            Action::Resume => {}
        }
        if !process.frame.valid_user() {
            self.finish(
                pid,
                Exit::Fault {
                    vector: 13,
                    error: 0,
                    address: 0,
                },
            )?;
        } else if self.table.state(pid)? == State::Running {
            if process.has_ready_thread() {
                self.table.suspend(pid)?;
            } else {
                let waiter = process
                    .first_pending_thread()
                    .expect("blocked process owns at least one pending wait");
                process.switch_thread(waiter);
                self.table.block(pid)?;
            }
        }
        self.refresh_thread_waiters();
        self.refresh_waiters();
        Ok(Some(pid))
    }

    /// Satisfies a Ring-3 read/exec not-present `#PF` inside a demand-paged `ET_DYN`
    /// read-only `PT_LOAD` segment, strictly rejecting write faults and `NX` violations.
    pub(super) fn try_demand_page(
        &mut self,
        slot: usize,
        error: u64,
        fault_addr: u64,
        memory: &mut Memory,
    ) -> bool {
        try_demand_page_parts(
            &mut self.processes,
            &mut self.text_cache,
            slot,
            error,
            fault_addr,
            memory,
        )
    }

    pub(super) fn finish(&mut self, pid: Pid, exit: Exit) -> Result<(), Error> {
        finish_parts(
            &mut self.table,
            &mut self.processes,
            &mut self.session,
            &mut self.broker,
            &mut self.block,
            &self.hw,
            pid,
            exit,
        )
    }

    pub(super) fn kill(&mut self, pid: Pid) -> Result<(), Error> {
        self.finish(pid, Exit::Killed)
    }

    pub(super) fn wait(&mut self, memory: &mut Memory, pid: Pid) -> Result<Option<Exit>, Error> {
        let State::Exited(exit) = self.table.state(pid)? else {
            return Ok(None);
        };
        let abnormal_exit = !matches!(exit, Exit::Code(0));
        let slot = self.table.slot(pid)?;
        let process = self.processes[slot].as_mut().expect("exited process");
        // Tear down any hardware VT-x VMs owned by this process BEFORE closing VMOs
        // so EPT table frames, VMCS/VMXON frames, and pinned VMO refs reclaim cleanly.
        let vm_teardown = self.vms.close_owner(pid.0);
        syscall::vm::reclaim_vm_teardown(vm_teardown, &mut self.vmos, memory);
        // Tear down hardware capabilities BEFORE `destroy_user`: disable Bus Master
        // first so devices cease DMA before frames are released, fence crashed/faulted
        // device owners with PCIe FLR where supported, unmap MMIO BAR PTEs without
        // releasing physical device addresses, and free contiguous DMA frames.
        let (claimed_bdfs, irq_teardowns, mmio_ranges, dma_buffers) = self.hw.close_owner(pid.0);
        for td in irq_teardowns {
            if td.is_msi {
                pcie::disable_msi(memory, &self.mcfg, td.bdf, td.cap_offset);
            } else {
                pcie::disable_msix(memory, &self.mcfg, td.bdf, td.cap_offset);
            }
            irq_dispatch::reset_msix_slot(td.vector_slot);
        }
        for bdf in &claimed_bdfs {
            pcie::set_command_bits(memory, &self.mcfg, *bdf, 0, 0x0004);
            if abnormal_exit {
                let _ = pcie::function_level_reset(memory, &self.mcfg, *bdf);
            }
        }
        for (va_base, pages) in mmio_ranges {
            memory
                .unmap_user_mmio(&mut process.space, va_base, pages)
                .map_err(Error::Memory)?;
        }
        for (va_base, phys_base, pages) in dma_buffers {
            memory
                .free_user_dma_for_owner(pid.0, &mut process.space, va_base, phys_base, pages)
                .map_err(Error::Memory)?;
        }
        for bdf in claimed_bdfs {
            iommu::unbind_owner_device(memory, pid.0, bdf.bus, bdf.device, bdf.function);
        }
        iommu::release_owner_domain(memory, pid.0);
        // Unmap all shared VMO pages BEFORE `destroy_user` so shared physical
        // frames still mapped by a peer are never prematurely freed.
        let (ranges, freed_frames) = self.vmos.close_owner(pid.0);
        for (base, pages) in ranges {
            memory
                .unmap_vmo_pages(&mut process.space, base, pages)
                .map_err(Error::Memory)?;
        }
        for frames in freed_frames {
            memory.release_vmo_frames(&frames);
        }
        // Unmap shared read-only `.text`/`.rodata` pages BEFORE `destroy_user` so
        // physical frames still mapped by sibling processes are never freed early.
        let shared_ro_ranges = core::mem::take(&mut process.shared_ro_ranges);
        for (base, pages) in shared_ro_ranges {
            memory
                .unmap_vmo_pages(&mut process.space, base, pages)
                .map_err(Error::Memory)?;
        }
        if let Some(digest) = process.text_digest.take() {
            self.text_cache.release(digest, memory);
        }
        memory
            .destroy_user(&mut process.space)
            .map_err(Error::Memory)?;
        self.processes[slot] = None;
        Ok(Some(self.table.reap(pid)?))
    }
}

/// Run one user execution slice with interrupts masked around `IA32_FS_BASE`
/// and FPU/SSE restore and save.
fn run_with_fpu(memory: &Memory, process: &mut Process) -> UserEvent {
    let _mask = Mask::acquire();
    let thread = &mut process.threads[process.active_thread];
    let fs_base = thread.fs_base;
    debug_assert!(rustic_kernel::process::threads::canonical_user(fs_base));
    // SAFETY: Single CPU with IF=0 held by `_mask` across MSR/FPU restore, user
    // execution, and save. `fs_base` was validated as canonical user or zero on
    // `THREAD_SPAWN`/`THREAD_SET_FS`. Hardware FXSR was enabled in
    // `interrupts::initialize()`, and Ring-0 kernel code is compiled soft-float/
    // no-SIMD so nothing between restore/run/save clobbers x87/SSE registers.
    unsafe {
        msr::write(msr::IA32_FS_BASE, fs_base);
        thread.fpu.restore();
        let event = memory.run_user(&process.space, &mut process.frame);
        thread.fpu.save();
        msr::write(msr::IA32_FS_BASE, 0);
        event
    }
}

pub(super) fn refresh_thread_waiters_parts(
    table: &mut Table,
    processes: &mut [Option<Process>],
    session: &super::native::Session,
    broker: &Broker,
    block: &super::block::Service,
    hw: &HwTable,
) -> bool {
    let mut woke_any_global = false;
    for (slot, proc_slot) in processes.iter_mut().enumerate().take(CAPACITY) {
        let Some(pid) = table.pid_at(slot) else {
            continue;
        };
        let state = table.state(pid).unwrap();
        if !matches!(state, State::Ready | State::Blocked | State::Running) {
            continue;
        }
        let process = proc_slot.as_mut().unwrap();
        let mut woke_any = false;
        for index in 0..process.threads.len() {
            if process.threads[index].state != ThreadState::Active
                || process.threads[index].running_on.is_some()
            {
                continue;
            }
            let Some(pending) = process.thread_pending(index) else {
                continue;
            };
            let result = match pending {
                Pending::Console => {
                    if session.console != pid.0 {
                        rustic_abi::runtime::Error::Denied.code()
                    } else if super::native::console::readiness() {
                        0
                    } else {
                        continue;
                    }
                }
                Pending::Any {
                    handles,
                    count,
                    deadline,
                } => {
                    let Some(value) = super::native::wait::readiness(
                        broker,
                        hw,
                        pid.0,
                        &handles[..count],
                        deadline,
                    ) else {
                        continue;
                    };
                    value
                }
                Pending::Ipc(handle) => match broker.peek(pid.0, handle) {
                    Ok(_) => 0,
                    Err(rustic_abi::ipc::Error::WouldBlock) => continue,
                    Err(error) => error.code(),
                },
                Pending::Block { handle, id } => match block.broker.wait(pid.0, handle, id) {
                    Ok(()) => 0,
                    Err(rustic_abi::block::Error::WouldBlock) => continue,
                    Err(error) => error.code(),
                },
                Pending::Futex { deadline_ns, .. } => {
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
            if index == process.active_thread {
                process.pending = None;
                process.frame.result(result);
            } else {
                process.threads[index].pending = None;
                process.threads[index].frame.result(result);
            }
            woke_any = true;
        }
        if woke_any {
            woke_any_global = true;
            if state == State::Blocked {
                table.wake(pid).unwrap();
            }
        }
    }
    woke_any_global
}

pub(super) fn try_demand_page_parts(
    processes: &mut [Option<Process>],
    text_cache: &mut SharedTextCache,
    slot: usize,
    error: u64,
    fault_addr: u64,
    memory: &mut Memory,
) -> bool {
    let present = (error & 1) != 0;
    let write = (error & 2) != 0;
    let user = (error & 4) != 0;
    let reserved = (error & 8) != 0;
    let fetch = (error & 16) != 0;
    if !user || present || write || reserved {
        return false;
    }
    let page_va = fault_addr & !(rustic_kernel::memory::PAGE_SIZE - 1);
    let Some(process) = processes.get_mut(slot).and_then(Option::as_mut) else {
        return false;
    };
    let Some(digest) = process.text_digest else {
        return false;
    };
    if process.shared_ro_ranges.iter().any(|&(base, pages)| {
        page_va >= base && page_va < base + pages * rustic_kernel::memory::PAGE_SIZE
    }) {
        return true;
    }
    let Some(Ok((frame, executable, reused))) =
        text_cache.resolve_demand_page(digest, process.load_bias, page_va, fetch, memory)
    else {
        return false;
    };
    if memory
        .map_shared_ro_pages(&mut process.space, page_va, &[frame], executable)
        .is_err()
    {
        return false;
    }
    process.shared_ro_ranges.push((page_va, 1));
    process.demand_faults += 1;
    if reused {
        process.shared_text_reused += 1;
    }
    true
}

#[allow(clippy::too_many_arguments)]
pub(super) fn finish_parts(
    table: &mut Table,
    processes: &mut [Option<Process>],
    session: &mut super::native::Session,
    broker: &mut Broker,
    block: &mut super::block::Service,
    hw: &HwTable,
    pid: Pid,
    exit: Exit,
) -> Result<(), Error> {
    table.finish(pid, exit)?;
    if session.console == pid.0 {
        session.console = 0;
    }
    processes[table.slot(pid)?]
        .as_mut()
        .unwrap()
        .clear_all_pending();
    broker.close_owner(pid.0);
    block.broker.close_owner(pid.0);
    let _ = refresh_thread_waiters_parts(table, processes, session, broker, block, hw);
    let _ = super::waiters::refresh_waiters_parts(table, processes, session, broker, block, hw);
    Ok(())
}

const USER_MIN: u64 = 4096;
const USER_LIMIT: u64 = 1u64 << 47;

/// Intercepts a Ring-3 `0x0F 0x05` (`syscall`) entry when the process has an armed
/// `SET_SYSCALL_TRAP` redirector, snapshotting registers into `trap.ctx_va`,
/// auto-disarming the one-shot trap, and redirecting Ring-3 execution to `handler_rip`.
///
/// Fails closed with `Exit::Fault` on any mismatch (such as an `int 0x80` bypass attempt)
/// or inaccessible `ctx_va`, never falling through to native kernel syscall dispatch.
pub(super) fn dispatch_syscall_trap(
    process: &mut Process,
    memory: &mut Memory,
) -> Result<(), Exit> {
    let Some(trap) = process.syscall_trap else {
        return Err(Exit::Fault {
            vector: 13,
            error: 0,
            address: 0,
        });
    };
    let next_rip = process.frame.rip;
    let Some(insn_rip) = next_rip.checked_sub(2) else {
        return Err(Exit::Fault {
            vector: 13,
            error: 0,
            address: 0,
        });
    };
    if !(USER_MIN..USER_LIMIT).contains(&insn_rip) || !(USER_MIN..USER_LIMIT).contains(&next_rip) {
        return Err(Exit::Fault {
            vector: 13,
            error: 0,
            address: 0,
        });
    }
    let mut insn = [0u8; 2];
    if memory
        .copy_from_user(&process.space, insn_rip, &mut insn)
        .is_err()
        || insn != [0x0F, 0x05]
    {
        return Err(Exit::Fault {
            vector: 13,
            error: 0,
            address: 0,
        });
    }
    let r = &process.frame.registers;
    let snap = rustic_abi::process::SyscallTrapFrame {
        r15: r[0],
        r14: r[1],
        r13: r[2],
        r12: r[3],
        r11: r[4],
        r10: r[5],
        r9: r[6],
        r8: r[7],
        rdi: r[8],
        rsi: r[9],
        rbp: r[10],
        rdx: r[11],
        rcx: r[12],
        rbx: r[13],
        rax: r[14],
        rip: next_rip,
        rsp: process.frame.rsp,
        rflags: process.frame.flags,
    };
    let frame_bytes = snap.to_le_bytes();
    if memory
        .copy_to_user(&process.space, trap.ctx_va, &frame_bytes)
        .is_err()
    {
        return Err(Exit::Fault {
            vector: 14,
            error: 6,
            address: trap.ctx_va,
        });
    }
    // One-shot auto-disarm so the Ring-3 trap handler can execute native RusticOS
    // syscalls via `0x0F 0x05` without recursing; the handler re-arms before resuming.
    process.syscall_trap = None;
    process.frame.rip = trap.handler_rip;
    process.frame.rsp = trap.trap_stack_top;
    process.frame.registers[8] = trap.ctx_va;
    process.frame.flags = 0x202;
    Ok(())
}
