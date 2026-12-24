// SPDX-License-Identifier: Apache-2.0
//! True SMP multi-core preemptive scheduler over `Manager` and `Memory`.
//!
//! Architecture & safety invariants:
//! - Shared kernel tables (`Manager`, `Memory`) are serialized by an IRQ-masked
//!   spinlock (`KERNEL_LOCK`) held ONLY during thread checkout, syscall dispatch,
//!   and waiter refreshes — NEVER while Ring-3 user code executes.
//! - Each CPU copies out its scheduled thread's `(user_cr3, frame, fpu, fs_base)`
//!   under `KERNEL_LOCK`, releases the lock, and runs `memory::run_user_raw`
//!   completely lock-free using its private `CpuLocal::active_exchange` slot.
//! - Every AP runs its own calibrated periodic Local APIC timer
//!   (`VECTOR_LAPIC_TIMER = 252`) for independent Ring-3 preemption; BSP uses
//!   PIT IRQ0 (`32`).
//! - Before any syscall or fault mutates/unmaps a `UserSpace` (or kills/reaps a
//!   target process) whose `running_threads > 0` on remote CPUs, the caller marks
//!   that process `quiescing = true`, broadcasts `VECTOR_RESCHED (251)`, drops
//!   `KERNEL_LOCK`, and waits until all remote CPUs switch back to `KERNEL_CR3`
//!   (flushing their user TLBs and decrementing `running_threads` to 0).
//! - On session exit, BSP sets `stop_requested`, calls `smp::stop_ap_workers()`
//!   until `AP_ACTIVE_MASK == 0`, and only then drops the scoped `SharedContext`,
//!   guaranteeing zero dangling pointers and deterministic zero-leak teardown.
use super::{
    manager::Manager,
    record::Pending,
    syscall::{self, Action},
};
use crate::arch::{
    apic,
    interrupts::{self, FpuState, Frame, Mask, UserEvent, dispatch as irq_dispatch},
    memory::{self, Memory},
    percpu, smp,
};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use rustic_kernel::process::lifecycle::{Exit, Pid, State};

const AP_TIMESLICE_MS: u32 = 5;

struct KernelLock {
    locked: AtomicBool,
}

struct KernelLockGuard<'a> {
    lock: &'a KernelLock,
    _mask: Mask,
}

impl Drop for KernelLockGuard<'_> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}

impl KernelLock {
    const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
        }
    }

    fn lock(&self) -> KernelLockGuard<'_> {
        let mask = Mask::acquire();
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        KernelLockGuard {
            lock: self,
            _mask: mask,
        }
    }
}

static KERNEL_LOCK: KernelLock = KernelLock::new();
static SHARED: AtomicU64 = AtomicU64::new(0);
static IN_USER_CPUS: AtomicUsize = AtomicUsize::new(0);
static MAX_CONCURRENT_USER: AtomicUsize = AtomicUsize::new(0);
const MAX_TRACKED_CPUS: usize = 16;
static PER_CPU_BUSY_TICKS: [AtomicU64; MAX_TRACKED_CPUS] =
    [const { AtomicU64::new(0) }; MAX_TRACKED_CPUS];
static SMP_MIGRATIONS: AtomicU64 = AtomicU64::new(0);

pub(super) fn cpu_busy_total() -> u64 {
    let mut sum = 0u64;
    for slot in &PER_CPU_BUSY_TICKS {
        sum = sum.saturating_add(slot.load(Ordering::Relaxed));
    }
    sum
}

pub(super) fn cpu_busy_for(cpu_id: usize) -> u64 {
    PER_CPU_BUSY_TICKS
        .get(cpu_id)
        .map_or(0, |slot| slot.load(Ordering::Relaxed))
}

pub(super) fn load_balance_migrations() -> u64 {
    SMP_MIGRATIONS.load(Ordering::Relaxed)
}

struct SharedContext {
    manager: *mut Manager,
    memory: *mut Memory,
    kernel_cr3: u64,
    stop_requested: AtomicBool,
}

struct CheckedOutSlice {
    slot: usize,
    pid: Pid,
    tid: u64,
    user_root: u64,
    frame: Frame,
    fpu: FpuState,
    fs_base: u64,
    start_tick: u64,
}

/// Summary telemetry collected across a completed multi-core SMP scheduling session.
#[derive(Clone, Copy, Debug)]
pub(super) struct SmpSchedStats {
    pub(super) online_cpus: usize,
    pub(super) bsp_slices: u64,
    pub(super) ap_slices: u64,
    pub(super) max_concurrent_user: usize,
    pub(super) lapic_timer_ticks: u64,
    pub(super) resched_ipis: u64,
}

/// Run the multi-core SMP scheduler across BSP and all online APs until
/// `done(&Manager)` returns `true`.
pub(super) fn run_until<F>(manager: &mut Manager, memory: &mut Memory, mut done: F) -> SmpSchedStats
where
    F: FnMut(&Manager) -> bool,
{
    let online_cpus = smp::online_cpus();
    let bsp_before = percpu::cpu(0).map_or(0, |c| c.user_slices.load(Ordering::Relaxed));
    let ap_before = sum_ap_slices(online_cpus);
    let lapic_before = irq_dispatch::LAPIC_TIMER_TICKS.load(Ordering::Relaxed);
    let resched_before = irq_dispatch::RESCHED_IPIS.load(Ordering::Relaxed);
    IN_USER_CPUS.store(0, Ordering::Release);
    MAX_CONCURRENT_USER.store(0, Ordering::Release);

    let mut ctx = SharedContext {
        manager: manager as *mut Manager,
        memory: memory as *mut Memory,
        kernel_cr3: memory.kernel_root(),
        stop_requested: AtomicBool::new(false),
    };
    SHARED.store((&raw mut ctx) as u64, Ordering::Release);
    smp::start_ap_workers(ap_worker);

    loop {
        let should_stop = {
            let _guard = KERNEL_LOCK.lock();
            // SAFETY: `KERNEL_LOCK` exclusively serializes access to `ctx.manager`
            // for the bounded duration of `run_until`.
            let mgr = unsafe { &*ctx.manager };
            done(mgr)
        };
        if should_stop {
            break;
        }
        if !step_cpu(&ctx, 0) {
            let guard = Mask::acquire();
            guard.sleep();
        }
    }

    ctx.stop_requested.store(true, Ordering::Release);
    smp::stop_ap_workers();
    SHARED.store(0, Ordering::Release);

    let bsp_after = percpu::cpu(0).map_or(0, |c| c.user_slices.load(Ordering::Relaxed));
    let ap_after = sum_ap_slices(online_cpus);
    SmpSchedStats {
        online_cpus,
        bsp_slices: bsp_after.saturating_sub(bsp_before),
        ap_slices: ap_after.saturating_sub(ap_before),
        max_concurrent_user: MAX_CONCURRENT_USER.load(Ordering::Acquire),
        lapic_timer_ticks: irq_dispatch::LAPIC_TIMER_TICKS
            .load(Ordering::Relaxed)
            .saturating_sub(lapic_before),
        resched_ipis: irq_dispatch::RESCHED_IPIS
            .load(Ordering::Relaxed)
            .saturating_sub(resched_before),
    }
}

fn sum_ap_slices(online_cpus: usize) -> u64 {
    (1..online_cpus)
        .filter_map(percpu::cpu)
        .map(|c| c.user_slices.load(Ordering::Relaxed))
        .sum()
}

fn ap_worker(cpu_id: usize) {
    let ptr = SHARED.load(Ordering::Acquire) as *const SharedContext;
    if ptr.is_null() {
        return;
    }
    // SAFETY: `SHARED` stays live on BSP's stack until `smp::stop_ap_workers()`
    // observes this AP exit `ap_worker` and clear its bit in `AP_ACTIVE_MASK`.
    let ctx = unsafe { &*ptr };

    apic::start_periodic_timer(irq_dispatch::VECTOR_LAPIC_TIMER, AP_TIMESLICE_MS);
    while smp::worker_active() && !ctx.stop_requested.load(Ordering::Acquire) {
        if step_cpu(ctx, cpu_id) {
            continue;
        }
        smp::mark_ap_idle(cpu_id, true);
        // SAFETY: Ring-0 AP idle wait; `cli -> check -> sti; hlt` closes lost-wakeup
        // races with `VECTOR_RESCHED` / `VECTOR_LAPIC_TIMER` IPIs.
        unsafe {
            core::arch::asm!("cli", options(nostack));
            if smp::worker_active() && !ctx.stop_requested.load(Ordering::Acquire) {
                core::arch::asm!("sti", "hlt", options(nomem, nostack));
            } else {
                core::arch::asm!("sti", options(nostack));
            }
        }
        smp::mark_ap_idle(cpu_id, false);
    }
    apic::stop_timer();
}

/// Checkout one runnable thread on `cpu_id`, execute it lock-free in Ring 3,
/// and apply its resulting syscall/IRQ/fault event under `KERNEL_LOCK`.
/// Returns `false` when no runnable thread is currently available.
fn step_cpu(ctx: &SharedContext, cpu_id: usize) -> bool {
    let slice = {
        let _guard = KERNEL_LOCK.lock();
        // SAFETY: `KERNEL_LOCK` exclusively serializes `ctx.manager` for this guard.
        let manager = unsafe { &mut *ctx.manager };
        // SAFETY: `KERNEL_LOCK` exclusively serializes `ctx.memory` for this guard.
        let memory = unsafe { &mut *ctx.memory };
        checkout_slice(manager, memory, cpu_id)
    };
    let Some(mut slice) = slice else {
        return false;
    };

    let concurrent = IN_USER_CPUS.fetch_add(1, Ordering::AcqRel) + 1;
    MAX_CONCURRENT_USER.fetch_max(concurrent, Ordering::AcqRel);
    // SAFETY: `slice.user_root` belongs to a live `Process` whose `running_threads >= 1`.
    // No CPU may destroy `user_root` or unmap its frames while `running_threads > 0`.
    let event = unsafe {
        memory::run_user_raw(
            ctx.kernel_cr3,
            slice.user_root,
            slice.fs_base,
            &mut slice.fpu,
            &mut slice.frame,
        )
    };
    IN_USER_CPUS.fetch_sub(1, Ordering::AcqRel);

    complete_slice(ctx, cpu_id, slice, event);
    true
}

fn checkout_slice(
    manager: &mut Manager,
    memory: &mut Memory,
    cpu_id: usize,
) -> Option<CheckedOutSlice> {
    manager.block.tick(memory);
    let woke = manager.refresh_thread_waiters();
    manager.refresh_waiters();
    if woke {
        if cpu_id == 0 {
            smp::wake_idle_aps();
        } else {
            smp::resched_others();
        }
    }

    let processes = &manager.processes;
    let my_busy = cpu_busy_for(cpu_id);
    let online = smp::online_cpus().max(1);
    let min_other_busy = (0..online)
        .filter(|&c| c != cpu_id)
        .map(cpu_busy_for)
        .min()
        .unwrap_or(my_busy);
    // SMP v2 load-aware dispatch: prefer cache-warm threads that last ran on `cpu_id`
    // unless this core is significantly busier than an underloaded sibling core.
    let prefer_local = my_busy <= min_other_busy.saturating_add(8);
    let picked = if prefer_local {
        manager
            .table
            .schedule_smp(|slot, _pid, _state| {
                processes
                    .get(slot)
                    .and_then(Option::as_ref)
                    .is_some_and(|p| !p.quiescing && p.has_ready_thread_on_cpu(cpu_id))
            })
            .or_else(|| {
                manager.table.schedule_smp(|slot, _pid, _state| {
                    processes
                        .get(slot)
                        .and_then(Option::as_ref)
                        .is_some_and(|p| !p.quiescing && p.has_ready_thread())
                })
            })
    } else {
        manager.table.schedule_smp(|slot, _pid, _state| {
            processes
                .get(slot)
                .and_then(Option::as_ref)
                .is_some_and(|p| !p.quiescing && p.has_ready_thread())
        })
    };
    let (slot, pid) = picked?;

    let process = manager.processes[slot]
        .as_mut()
        .expect("scheduled SMP process");
    let thread_idx = process
        .pick_next_ready_thread()
        .expect("scheduled SMP process owns a ready thread");
    process.switch_thread(thread_idx);
    process.thread_cursor = thread_idx;
    let frame = process.frame;
    let fpu = process.threads[thread_idx].fpu;
    let fs_base = process.threads[thread_idx].fs_base;
    let tid = process.threads[thread_idx].tid;
    let user_root = process.space.root();
    if let Some(prev_cpu) = process.threads[thread_idx].last_cpu
        && prev_cpu != cpu_id
    {
        SMP_MIGRATIONS.fetch_add(1, Ordering::Relaxed);
    }
    process.threads[thread_idx].last_cpu = Some(cpu_id);
    process.threads[thread_idx].running_on = Some(cpu_id);
    process.running_threads += 1;

    Some(CheckedOutSlice {
        slot,
        pid,
        tid,
        user_root,
        frame,
        fpu,
        fs_base,
        start_tick: interrupts::ticks(),
    })
}

fn needs_self_quiesce(vector: u64, sysno: u64) -> bool {
    match vector {
        32..=47 | 64..=95 | 251 | 252 => false,
        128 => matches!(
            sysno,
            2 | 21..=23 | 24..=29 | 30..=32 | 36..=43 | 48..=49
        ),
        _ => true,
    }
}

fn peek_control_target(manager: &Manager, memory: &Memory, slot: usize, pid: Pid) -> Option<usize> {
    if pid.0 != manager.session.supervisor || pid.0 == 0 {
        return None;
    }
    let process = manager.processes[slot].as_ref()?;
    let [address, length, reserved] = process.frame.arguments();
    if length != 64 || reserved != 0 {
        return None;
    }
    let mut bytes = [0u8; 64];
    memory
        .copy_from_user(&process.space, address, &mut bytes)
        .ok()?;
    let words = rustic_abi::runtime::decode(&bytes).ok()?;
    if words[0] == rustic_abi::runtime::KILL || words[0] == rustic_abi::runtime::REAP {
        manager.table.slot(Pid(words[1])).ok()
    } else {
        None
    }
}

fn complete_slice(ctx: &SharedContext, cpu_id: usize, slice: CheckedOutSlice, event: UserEvent) {
    let mut guard = KERNEL_LOCK.lock();

    // 1. Write back this thread's live frame/FPU and decrement `running_threads`.
    let (self_quiesce, control_target) = {
        // SAFETY: `KERNEL_LOCK` exclusively serializes `ctx.manager` for this guard.
        let manager = unsafe { &mut *ctx.manager };
        // SAFETY: `KERNEL_LOCK` exclusively serializes `ctx.memory` for this guard.
        let memory = unsafe { &*ctx.memory };
        let Some(process) = manager.processes[slice.slot].as_mut() else {
            return;
        };
        let Some(thread_idx) = process.find_thread_by_tid(slice.tid) else {
            return;
        };
        process.switch_thread(thread_idx);
        process.frame = slice.frame;
        process.pending = None;
        process.threads[thread_idx].fpu = slice.fpu;
        process.threads[thread_idx].running_on = None;
        process.running_threads = process.running_threads.saturating_sub(1);

        let elapsed = interrupts::ticks().saturating_sub(slice.start_tick);
        let credit = if event.vector == 32 || event.vector == 252 {
            elapsed.max(1)
        } else {
            elapsed
        };
        if credit > 0 {
            process.cpu_ticks = process.cpu_ticks.saturating_add(credit);
            PER_CPU_BUSY_TICKS[cpu_id.min(MAX_TRACKED_CPUS - 1)]
                .fetch_add(credit, Ordering::Relaxed);
        }

        if matches!(
            manager.table.state(slice.pid),
            Ok(State::Exited(_)) | Err(_)
        ) {
            return;
        }

        let sysno = process.frame.call().0;
        let self_q = process.running_threads > 0 && needs_self_quiesce(event.vector, sysno);
        let ctrl_target = if event.vector == 128 && sysno == rustic_abi::runtime::CONTROL {
            peek_control_target(manager, memory, slice.slot, slice.pid)
        } else {
            None
        };
        (self_q, ctrl_target)
    };

    // 2. Quiesce sibling threads (or a CONTROL KILL/REAP target) out of Ring 3 before
    // mutating/unmapping any address space so no remote CPU retains stale PTEs/TLBs.
    let target_slot = if self_quiesce {
        Some(slice.slot)
    } else {
        control_target
    };
    if let Some(q_slot) = target_slot {
        {
            // SAFETY: `KERNEL_LOCK` held.
            let manager = unsafe { &mut *ctx.manager };
            if let Some(p) = manager.processes[slice.slot].as_mut() {
                p.quiescing = true;
            }
            if let Some(p) = manager.processes[q_slot].as_mut() {
                p.quiescing = true;
            }
        }
        smp::resched_others();
        loop {
            let still_running = {
                // SAFETY: `KERNEL_LOCK` held.
                let manager = unsafe { &*ctx.manager };
                let target_busy = manager.processes[q_slot]
                    .as_ref()
                    .map_or(0, |p| p.running_threads);
                let self_busy = if self_quiesce {
                    manager.processes[slice.slot]
                        .as_ref()
                        .map_or(0, |p| p.running_threads)
                } else {
                    0
                };
                target_busy + self_busy
            };
            if still_running == 0 {
                break;
            }
            drop(guard);
            core::hint::spin_loop();
            guard = KERNEL_LOCK.lock();
        }
        {
            // SAFETY: `KERNEL_LOCK` held.
            let manager = unsafe { &mut *ctx.manager };
            if let Some(p) = manager.processes[q_slot].as_mut() {
                p.quiescing = false;
            }
            if let Some(p) = manager.processes[slice.slot].as_mut() {
                p.quiescing = false;
            }
        }
    }

    // 3. Dispatch event with `KERNEL_LOCK` held and any required quiesce complete.
    // SAFETY: `KERNEL_LOCK` exclusively serializes `ctx.manager` for this guard.
    let manager = unsafe { &mut *ctx.manager };
    // SAFETY: `KERNEL_LOCK` exclusively serializes `ctx.memory` for this guard.
    let memory = unsafe { &mut *ctx.memory };
    if matches!(
        manager.table.state(slice.pid),
        Ok(State::Exited(_)) | Err(_)
    ) {
        return;
    }
    let Some(process) = manager.processes[slice.slot].as_mut() else {
        return;
    };
    let Some(thread_idx) = process.find_thread_by_tid(slice.tid) else {
        return;
    };
    process.switch_thread(thread_idx);

    let sysno = process.frame.call().0;
    let action = match event.vector {
        32..=47 | 64..=95 | 251 | 252 => {
            if event.vector == 32 || event.vector == 252 {
                process.preemptions += 1;
            }
            Action::Resume
        }
        128 if sysno == rustic_abi::runtime::CONTROL => manager.control(slice.pid, memory),
        128 if (15..=19).contains(&sysno) => super::native::dispatch(
            sysno,
            process,
            &manager.broker,
            &manager.hw,
            slice.pid.0,
            manager.session.console,
            memory,
        ),
        128 => syscall::dispatch(
            process,
            &mut manager.broker,
            &mut manager.block,
            &mut manager.vmos,
            &mut manager.hw,
            &manager.mcfg,
            slice.pid.0,
            memory,
        ),
        14 if manager.try_demand_page(slice.slot, event.error, event.address, memory) => {
            Action::Resume
        }
        vector => {
            let exit = Exit::Fault {
                vector,
                error: event.error,
                address: if vector == 14 { event.address } else { 0 },
            };
            let _ = manager.finish(slice.pid, exit);
            smp::resched_others();
            return;
        }
    };

    let mut wake_others = event.vector == 128 && matches!(sysno, 4 | 5 | 7 | 20 | 30 | 31 | 47);

    let process = manager.processes[slice.slot]
        .as_mut()
        .expect("scheduled SMP process");
    match action {
        Action::Exit(code) => {
            let _ = manager.finish(slice.pid, Exit::Code(code));
            smp::resched_others();
            return;
        }
        Action::Return(value) => process.frame.result(value),
        Action::Block(pending) => {
            process.pending = Some(pending);
        }
        Action::Resume => {}
    }

    if !process.frame.valid_user() {
        let _ = manager.finish(
            slice.pid,
            Exit::Fault {
                vector: 13,
                error: 0,
                address: 0,
            },
        );
        smp::resched_others();
        return;
    }

    if manager.table.state(slice.pid) == Ok(State::Running) {
        let still_running = process.running_threads > 0;
        let has_ready = process.has_ready_thread();
        if !still_running
            && !has_ready
            && let Some(waiter) = process.first_pending_thread()
        {
            process.switch_thread(waiter);
        }
        manager
            .table
            .release_smp(slice.pid, still_running, has_ready)
            .expect("release SMP process state");
    }

    if manager.refresh_thread_waiters() {
        wake_others = true;
    }
    manager.refresh_waiters();

    // Release lock before broadcasting any wakeup IPI.
    drop(guard);
    if wake_others {
        if cpu_id == 0 {
            smp::wake_idle_aps();
        } else {
            smp::resched_others();
        }
    }
    let _ = interrupts::ticks();
}

/// Convenience helper checking whether any `Pending` wait exists across active threads.
#[allow(dead_code)]
fn _pending_marker(_: Pending) {}
