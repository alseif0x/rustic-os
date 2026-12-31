// SPDX-License-Identifier: Apache-2.0
//! True SMP multi-core preemptive scheduler with fine-grained ordered subsystem
//! locks (`M48`) and per-CPU idle `HLT` + targeted `VECTOR_RESCHED` IPI wakeups.
//!
//! Architecture & safety invariants:
//! - Eliminates the global big kernel lock (`KERNEL_LOCK`) in favor of five
//!   independent IRQ-masked subsystem spinlocks acquired strictly in ascending
//!   [`LockLevel`] order (`1 < 2 < 3 < 4 < 5`), checked on every acquisition
//!   against `CpuLocal::lock_order`:
//!   1. `SCHED_LOCK (1)`: process lifecycle `Table`, `processes`, `session`
//!   2. `IPC_LOCK   (2)`: IPC `Broker`
//!   3. `VMO_LOCK   (3)`: `VmoTable`, `SharedTextCache`
//!   4. `HW_LOCK    (4)`: `HwTable`, `block::Service`, `mcfg`
//!   5. `MEM_LOCK   (5)`: physical frame allocator & page-table `Memory`
//! - Read-only stateless syscalls (`QUERY`, `GET_PID`, `CLOCK`, `THREAD_ID`,
//!   `MONOTONIC_NS`, `WALL_NS`) execute completely lock-free on the calling CPU
//!   without acquiring any subsystem lock.
//! - Timer preemptions, `REPORT`, `THREAD_YIELD`, `THREAD_SET_FS`, and
//!   `FUTEX_WAKE` acquire ONLY `SCHED_LOCK (1)`, never serializing sibling CPUs
//!   inside `IPC`, `VMO`, `HW`, or `MEM`.
//! - Idle APs stop their periodic Local APIC timer before parking in `cli ->
//!   check(RUNQUEUE_EPOCH) -> sti; hlt` so idle cores never burn host CPU on
//!   timer ticks and wake instantaneously via targeted `VECTOR_RESCHED` IPIs.
use super::{
    manager::{self, Manager},
    record::Pending,
    syscall::{self, Action},
    waiters,
};
use crate::arch::{
    apic,
    interrupts::{self, FpuState, Frame, Mask, UserEvent, dispatch as irq_dispatch},
    memory::{self, Memory},
    percpu, rtc, smp,
};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use rustic_kernel::{
    process::{
        abi as core_abi,
        lifecycle::{CAPACITY, Exit, Pid, State},
    },
    sync::{LockLevel, LockTelemetry},
};

const AP_TIMESLICE_MS: u32 = 5;
const MAX_FAST_SYSCALL_BURST: u64 = 16;
const MAX_TRACKED_CPUS: usize = 16;

struct OrderedSpinLock<const LEVEL: u8> {
    locked: AtomicBool,
}

struct OrderedLockGuard<'a, const LEVEL: u8> {
    lock: &'a OrderedSpinLock<LEVEL>,
    level: LockLevel,
    _mask: Mask,
}

impl<const LEVEL: u8> Drop for OrderedLockGuard<'_, LEVEL> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
        if let Some(cpu) = percpu::current() {
            cpu.lock_order.pop(self.level);
        }
    }
}

impl<const LEVEL: u8> OrderedSpinLock<LEVEL> {
    const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
        }
    }

    fn lock(&self) -> OrderedLockGuard<'_, LEVEL> {
        let level = LockLevel::from_raw(LEVEL).expect("valid lock level 1..=5");
        let mut contended = false;
        let mask = loop {
            let mask = Mask::acquire();
            if let Some(cpu) = percpu::current()
                && let Err(violation) = cpu.lock_order.try_push(level)
            {
                LOCK_TELEMETRY.record_violation();
                panic!(
                    "SMP lock-order violation on CPU {}: requested {:?} while holding mask {:#x}",
                    cpu.cpu_id.load(Ordering::Relaxed),
                    violation.requested,
                    violation.held_mask
                );
            }
            if self
                .locked
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                break mask;
            }
            if let Some(cpu) = percpu::current() {
                cpu.lock_order.pop(level);
            }
            contended = true;
            let outer_if_disabled = !mask.was_enabled();
            // Restore caller IF while spinning so a waiting CPU can still service
            // timer ticks and synchronous TLB shootdown IPIs from the lock holder.
            drop(mask);
            while self.locked.load(Ordering::Relaxed) {
                if outer_if_disabled {
                    let _ = smp::service_pending_shootdown();
                }
                core::hint::spin_loop();
            }
        };
        LOCK_TELEMETRY.record_acquire(level, contended);
        OrderedLockGuard {
            lock: self,
            level,
            _mask: mask,
        }
    }
}

static SCHED_LOCK: OrderedSpinLock<1> = OrderedSpinLock::new();
static IPC_LOCK: OrderedSpinLock<2> = OrderedSpinLock::new();
static VMO_LOCK: OrderedSpinLock<3> = OrderedSpinLock::new();
static HW_LOCK: OrderedSpinLock<4> = OrderedSpinLock::new();
static MEM_LOCK: OrderedSpinLock<5> = OrderedSpinLock::new();
static LOCK_TELEMETRY: LockTelemetry = LockTelemetry::new();

static SHARED: AtomicU64 = AtomicU64::new(0);
static RUNQUEUE_EPOCH: AtomicU64 = AtomicU64::new(0);
static IN_USER_CPUS: AtomicUsize = AtomicUsize::new(0);
static MAX_CONCURRENT_USER: AtomicUsize = AtomicUsize::new(0);
static FAST_SYSCALLS: AtomicU64 = AtomicU64::new(0);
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

#[inline]
fn notify_runnable(sender_cpu: usize) {
    RUNQUEUE_EPOCH.fetch_add(1, Ordering::AcqRel);
    let _ = smp::wake_idle_cpus(sender_cpu);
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
    syscall_trap_armed: bool,
    start_tick: u64,
    fast_calls: u64,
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
    pub(super) idle_halts: u64,
    pub(super) idle_wakes: u64,
    pub(super) fast_syscalls: u64,
    pub(super) lock_checks: u64,
    pub(super) lock_violations: u64,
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
    let halts_before = sum_idle_halts(online_cpus);
    let wakes_before = smp::idle_wakes();
    let fast_before = FAST_SYSCALLS.load(Ordering::Relaxed);
    let lock_before = LOCK_TELEMETRY.snapshot();
    let lapic_before = irq_dispatch::LAPIC_TIMER_TICKS.load(Ordering::Relaxed);
    let resched_before = irq_dispatch::RESCHED_IPIS.load(Ordering::Relaxed);
    IN_USER_CPUS.store(0, Ordering::Release);
    MAX_CONCURRENT_USER.store(0, Ordering::Release);

    let mut ctx = SharedContext {
        manager: &raw mut *manager,
        memory: &raw mut *memory,
        kernel_cr3: memory.kernel_root(),
        stop_requested: AtomicBool::new(false),
    };
    SHARED.store((&raw mut ctx) as u64, Ordering::Release);
    RUNQUEUE_EPOCH.fetch_add(1, Ordering::AcqRel);
    smp::start_ap_workers(ap_worker);

    loop {
        let should_stop = {
            let _sched = SCHED_LOCK.lock();
            // SAFETY: `done` inspects only scheduler/session fields (`table`,
            // `processes`, `session`) protected by `SCHED_LOCK`.
            let mgr = unsafe { &*ctx.manager };
            done(mgr)
        };
        if should_stop {
            break;
        }
        let epoch_before = RUNQUEUE_EPOCH.load(Ordering::Acquire);
        if !step_cpu(&ctx, 0, None) {
            park_bsp_idle(&ctx, epoch_before);
        }
    }

    ctx.stop_requested.store(true, Ordering::Release);
    RUNQUEUE_EPOCH.fetch_add(1, Ordering::AcqRel);
    smp::stop_ap_workers();
    SHARED.store(0, Ordering::Release);

    let bsp_after = percpu::cpu(0).map_or(0, |c| c.user_slices.load(Ordering::Relaxed));
    let ap_after = sum_ap_slices(online_cpus);
    let halts_after = sum_idle_halts(online_cpus);
    let lock_after = LOCK_TELEMETRY.snapshot();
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
        idle_halts: halts_after.saturating_sub(halts_before),
        idle_wakes: smp::idle_wakes().saturating_sub(wakes_before),
        fast_syscalls: FAST_SYSCALLS
            .load(Ordering::Relaxed)
            .saturating_sub(fast_before),
        lock_checks: lock_after
            .order_checks
            .saturating_sub(lock_before.order_checks),
        lock_violations: lock_after.violations.saturating_sub(lock_before.violations),
    }
}

fn sum_ap_slices(online_cpus: usize) -> u64 {
    (1..online_cpus)
        .filter_map(percpu::cpu)
        .map(|c| c.user_slices.load(Ordering::Relaxed))
        .sum()
}

fn sum_idle_halts(online_cpus: usize) -> u64 {
    (0..online_cpus)
        .filter_map(percpu::cpu)
        .map(|c| c.idle_halts.load(Ordering::Relaxed))
        .sum()
}

fn park_bsp_idle(ctx: &SharedContext, epoch_before: u64) {
    // SAFETY: Ring-0 BSP idle wait using Dekker `CPU_IDLE_MASK` + `RUNQUEUE_EPOCH`
    // ordering with `IF=0` followed by `sti; hlt` shadow to guarantee zero lost wakeups.
    unsafe {
        core::arch::asm!("cli", options(nostack));
    }
    smp::mark_cpu_idle(0, true);
    let should_halt = !ctx.stop_requested.load(Ordering::Acquire)
        && RUNQUEUE_EPOCH.load(Ordering::Acquire) == epoch_before;
    if should_halt {
        if let Some(slot) = percpu::cpu(0) {
            slot.idle_halts.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: `IF=0` above; `sti; hlt` atomically enables interrupts (PIT IRQ0 /
        // directed `VECTOR_RESCHED` / MSI-X) and halts until the next interrupt.
        unsafe {
            core::arch::asm!("sti", "hlt", options(nomem, nostack));
        }
    } else {
        // SAFETY: Re-enable interrupts when new work arrived in the race window.
        unsafe {
            core::arch::asm!("sti", options(nostack));
        }
    }
    smp::mark_cpu_idle(0, false);
}

fn ap_worker(cpu_id: usize) {
    let ptr = SHARED.load(Ordering::Acquire) as *const SharedContext;
    if ptr.is_null() {
        return;
    }
    // SAFETY: `SHARED` stays live on BSP's stack until `smp::stop_ap_workers()`
    // observes this AP exit `ap_worker` and clear its bit in `AP_ACTIVE_MASK`.
    let ctx = unsafe { &*ptr };

    let mut timer_active = false;
    while smp::worker_active() && !ctx.stop_requested.load(Ordering::Acquire) {
        let epoch_before = RUNQUEUE_EPOCH.load(Ordering::Acquire);
        if step_cpu(ctx, cpu_id, Some(&mut timer_active)) {
            continue;
        }
        if timer_active {
            apic::stop_timer();
            timer_active = false;
        }
        // SAFETY: Ring-0 AP idle wait; `cli -> mark_cpu_idle -> recheck epoch -> sti; hlt`
        // prevents both lost wakeups and idle LAPIC timer storms.
        unsafe {
            core::arch::asm!("cli", options(nostack));
        }
        smp::mark_cpu_idle(cpu_id, true);
        let should_halt = smp::worker_active()
            && !ctx.stop_requested.load(Ordering::Acquire)
            && RUNQUEUE_EPOCH.load(Ordering::Acquire) == epoch_before;
        if should_halt {
            if let Some(slot) = percpu::cpu(cpu_id) {
                slot.idle_halts.fetch_add(1, Ordering::Relaxed);
            }
            // SAFETY: `sti; hlt` shadow atomically unmasks `VECTOR_RESCHED` and halts.
            unsafe {
                core::arch::asm!("sti", "hlt", options(nomem, nostack));
            }
        } else {
            // SAFETY: Re-enable interrupts when new work arrived before halting.
            unsafe {
                core::arch::asm!("sti", options(nostack));
            }
        }
        smp::mark_cpu_idle(cpu_id, false);
    }
    if timer_active {
        apic::stop_timer();
    }
}

/// Handle stateless read-only syscalls completely lock-free on the calling CPU.
///
/// The caller re-enters Ring 3 with this same frame, so a frame that can no longer be
/// resumed is left to `complete_slice`, which terminates only the offending process.
#[inline]
fn try_fast_syscall(slice: &mut CheckedOutSlice, event: &UserEvent) -> bool {
    if slice.syscall_trap_armed
        || event.vector != 128
        || slice.frame.arguments() != [0; 3]
        || !slice.frame.valid_user()
    {
        return false;
    }
    let (sysno, _) = slice.frame.call();
    let result = match sysno {
        core_abi::QUERY => core_abi::VERSION,
        core_abi::GET_PID => slice.pid.0,
        rustic_abi::runtime::CLOCK => interrupts::ticks(),
        rustic_abi::thread::ID => slice.tid,
        rustic_abi::time::MONOTONIC_NS => apic::monotonic_ns(),
        rustic_abi::time::WALL_NS => rtc::wall_ns(),
        _ => return false,
    };
    slice.frame.result(result);
    slice.fast_calls = slice.fast_calls.saturating_add(1);
    FAST_SYSCALLS.fetch_add(1, Ordering::Relaxed);
    true
}

/// Checkout one runnable thread on `cpu_id`, execute it lock-free in Ring 3
/// (servicing stateless fast-path syscalls with zero locks), and apply its
/// resulting syscall/IRQ/fault event using narrow ordered subsystem locks.
fn step_cpu(ctx: &SharedContext, cpu_id: usize, ap_timer: Option<&mut bool>) -> bool {
    let Some(mut slice) = checkout_slice(ctx, cpu_id) else {
        return false;
    };

    if let Some(timer_active) = ap_timer
        && !*timer_active
    {
        apic::start_periodic_timer(irq_dispatch::VECTOR_LAPIC_TIMER, AP_TIMESLICE_MS);
        *timer_active = true;
    }

    let concurrent = IN_USER_CPUS.fetch_add(1, Ordering::AcqRel) + 1;
    MAX_CONCURRENT_USER.fetch_max(concurrent, Ordering::AcqRel);
    let mut fast_burst = 0u64;
    let event = loop {
        // SAFETY: `slice.user_root` belongs to a live `Process` whose `running_threads >= 1`.
        // No CPU may destroy `user_root` or unmap its frames while `running_threads > 0`.
        let ev = unsafe {
            memory::run_user_raw(
                ctx.kernel_cr3,
                slice.user_root,
                slice.fs_base,
                &mut slice.fpu,
                &mut slice.frame,
            )
        };
        if fast_burst < MAX_FAST_SYSCALL_BURST && try_fast_syscall(&mut slice, &ev) {
            fast_burst += 1;
            continue;
        }
        break ev;
    };
    IN_USER_CPUS.fetch_sub(1, Ordering::AcqRel);

    complete_slice(ctx, cpu_id, slice, event);
    true
}

fn has_any_pending_waiter(
    table: &rustic_kernel::process::lifecycle::Table,
    processes: &[Option<super::record::Process>],
) -> bool {
    for slot in 0..CAPACITY {
        let Some(pid) = table.pid_at(slot) else {
            continue;
        };
        let Ok(state) = table.state(pid) else {
            continue;
        };
        if state == State::Blocked {
            return true;
        }
        if matches!(state, State::Ready | State::Running)
            && let Some(proc) = processes.get(slot).and_then(Option::as_ref)
            && proc.first_pending_thread().is_some()
        {
            return true;
        }
    }
    false
}

fn checkout_slice(ctx: &SharedContext, cpu_id: usize) -> Option<CheckedOutSlice> {
    let _sched = SCHED_LOCK.lock();
    // SAFETY: `SCHED_LOCK (1)` exclusively serializes `table`, `processes`, `session`, and `sched_policy`.
    let (table, processes, session, sched_policy) = unsafe {
        (
            &mut (*ctx.manager).table,
            &mut (*ctx.manager).processes,
            &(*ctx.manager).session,
            &mut (*ctx.manager).sched_policy,
        )
    };

    let mut woke = false;
    if has_any_pending_waiter(table, processes) {
        let _ipc = IPC_LOCK.lock();
        let _hw = HW_LOCK.lock();
        // SAFETY: `IPC_LOCK (2)` serializes `broker`; `HW_LOCK (4)` serializes `hw` & `block`.
        let (broker, hw, block) = unsafe {
            (
                &(*ctx.manager).broker,
                &(*ctx.manager).hw,
                &mut (*ctx.manager).block,
            )
        };
        if block.has_pending() {
            let _mem = MEM_LOCK.lock();
            // SAFETY: `MEM_LOCK (5)` exclusively serializes `memory`.
            let memory = unsafe { &mut *ctx.memory };
            block.tick(memory);
        }
        let w1 =
            manager::refresh_thread_waiters_parts(table, processes, session, broker, block, hw);
        let w2 = waiters::refresh_waiters_parts(table, processes, session, broker, block, hw);
        woke = w1 || w2;
    }

    let my_busy = cpu_busy_for(cpu_id);
    let online = smp::online_cpus().max(1);
    let min_other_busy = (0..online)
        .filter(|&c| c != cpu_id)
        .map(cpu_busy_for)
        .min()
        .unwrap_or(my_busy);
    // SMP v2 load-aware dispatch with 3-class weighted policy (`>= 5%` background floor).
    let prefer_local = my_busy <= min_other_busy.saturating_add(8);
    let mut ready_classes = [false; 3];
    for slot in 0..CAPACITY {
        if let Some(pid) = table.pid_at(slot)
            && matches!(table.state(pid), Ok(State::Ready | State::Running))
            && let Some(p) = processes.get(slot).and_then(Option::as_ref)
            && !p.quiescing
            && p.has_ready_thread()
        {
            ready_classes[(p.sched_class as usize).min(2)] = true;
        }
    }
    let picked = sched_policy
        .select_from_mask(ready_classes)
        .map(rustic_kernel::process::sched_policy::SchedClass::as_u8)
        .and_then(|want_class| {
            let matches_any = |slot: usize, _pid: Pid, _state: State| {
                processes
                    .get(slot)
                    .and_then(Option::as_ref)
                    .is_some_and(|p| {
                        !p.quiescing && p.sched_class == want_class && p.has_ready_thread()
                    })
            };
            if prefer_local {
                table
                    .schedule_smp(|slot, _pid, _state| {
                        processes
                            .get(slot)
                            .and_then(Option::as_ref)
                            .is_some_and(|p| {
                                !p.quiescing
                                    && p.sched_class == want_class
                                    && p.has_ready_thread_on_cpu(cpu_id)
                            })
                    })
                    .or_else(|| table.schedule_smp(matches_any))
            } else {
                table.schedule_smp(matches_any)
            }
        });

    let slice = if let Some((slot, pid)) = picked {
        let process = processes[slot].as_mut().expect("scheduled SMP process");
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
        let syscall_trap_armed = process.syscall_trap.is_some();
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
            syscall_trap_armed,
            start_tick: interrupts::ticks(),
            fast_calls: 0,
        })
    } else {
        None
    };

    drop(_sched);
    if woke {
        notify_runnable(cpu_id);
    }
    slice
}

fn needs_self_quiesce(vector: u64, sysno: u64) -> bool {
    match vector {
        32..=47 | 64..=95 | 251 | 252 => false,
        128 => matches!(
            sysno,
            2 | 21..=23 | 24..=29 | 30..=32 | 36..=43 | 48..=49 | 52..=54 | 56..=58
        ),
        _ => true,
    }
}

fn peek_control_target(
    table: &rustic_kernel::process::lifecycle::Table,
    processes: &[Option<super::record::Process>],
    session: &super::native::Session,
    memory: &Memory,
    slot: usize,
    pid: Pid,
) -> Option<usize> {
    if pid.0 != session.supervisor || pid.0 == 0 {
        return None;
    }
    let process = processes[slot].as_ref()?;
    let [address, length, reserved] = process.frame.arguments();
    if length != 64 || reserved != 0 {
        return None;
    }
    let mut bytes = [0u8; 64];
    memory
        .copy_from_user(&process.space, address, &mut bytes)
        .ok()?;
    let words = rustic_abi::runtime::decode(&bytes).ok()?;
    if words[0] == rustic_abi::runtime::KILL {
        let slot = table.slot(Pid(words[1])).ok()?;
        processes[slot]
            .as_ref()
            .is_some_and(|p| p.running_threads > 0)
            .then_some(slot)
    } else if words[0] == rustic_abi::runtime::REAP {
        let pid = Pid(words[1]);
        if !matches!(table.state(pid), Ok(State::Exited(_))) {
            return None;
        }
        let slot = table.slot(pid).ok()?;
        processes[slot]
            .as_ref()
            .is_some_and(|p| p.running_threads > 0)
            .then_some(slot)
    } else {
        None
    }
}

fn complete_slice(ctx: &SharedContext, cpu_id: usize, slice: CheckedOutSlice, event: UserEvent) {
    let mut sched_guard = SCHED_LOCK.lock();

    // 1. Write back this thread's live frame/FPU and decrement `running_threads`
    // under `SCHED_LOCK (1)` only.
    let (self_quiesce, control_target) = {
        // SAFETY: `SCHED_LOCK (1)` serializes `table`, `processes`, and `session`.
        let (table, processes, session) = unsafe {
            (
                &(*ctx.manager).table,
                &mut (*ctx.manager).processes,
                &(*ctx.manager).session,
            )
        };
        let Some(process) = processes[slice.slot].as_mut() else {
            return;
        };
        let Some(thread_idx) = process.find_thread_by_tid(slice.tid) else {
            return;
        };
        process.switch_thread(thread_idx);
        process.frame = slice.frame;
        process.pending = None;
        process.calls = process.calls.saturating_add(slice.fast_calls);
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

        if matches!(table.state(slice.pid), Ok(State::Exited(_)) | Err(_)) {
            return;
        }

        let sysno = process.frame.call().0;
        let self_q = process.running_threads > 0
            && (process.syscall_trap.is_some() || needs_self_quiesce(event.vector, sysno));
        let ctrl_target = if event.vector == 128
            && process.syscall_trap.is_none()
            && sysno == rustic_abi::runtime::CONTROL
        {
            let _mem = MEM_LOCK.lock();
            // SAFETY: `MEM_LOCK (5)` serializes `memory`.
            let memory = unsafe { &*ctx.memory };
            peek_control_target(table, processes, session, memory, slice.slot, slice.pid)
        } else {
            None
        };
        (self_q, ctrl_target)
    };

    // 2. Quiesce sibling threads (or a CONTROL KILL/REAP target) out of Ring 3
    // before mutating/unmapping any address space so no remote CPU retains stale TLBs.
    let target_slot = if self_quiesce {
        Some(slice.slot)
    } else {
        control_target
    };
    if let Some(q_slot) = target_slot {
        {
            // SAFETY: `SCHED_LOCK (1)` held.
            let processes = unsafe { &mut (*ctx.manager).processes };
            if let Some(p) = processes[slice.slot].as_mut() {
                p.quiescing = true;
            }
            if let Some(p) = processes[q_slot].as_mut() {
                p.quiescing = true;
            }
        }
        smp::resched_others();
        loop {
            let still_running = {
                // SAFETY: `SCHED_LOCK (1)` held.
                let processes = unsafe { &(*ctx.manager).processes };
                let target_busy = processes[q_slot].as_ref().map_or(0, |p| p.running_threads);
                let self_busy = if self_quiesce {
                    processes[slice.slot]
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
            drop(sched_guard);
            core::hint::spin_loop();
            sched_guard = SCHED_LOCK.lock();
        }
        {
            // SAFETY: `SCHED_LOCK (1)` held.
            let processes = unsafe { &mut (*ctx.manager).processes };
            if let Some(p) = processes[q_slot].as_mut() {
                p.quiescing = false;
            }
            if let Some(p) = processes[slice.slot].as_mut() {
                p.quiescing = false;
            }
        }
    }

    // 2b. Fast lock-free checkout path for `VM_RUN` (`55`) so hardware VT-x / AMD-V
    // execution never holds `SCHED_LOCK`/`VMO_LOCK`/`HW_LOCK`/`MEM_LOCK` (`IF = 0`)
    // across multi-millisecond guest slices or remote `VMCLEAR` IPIs.
    let vm_run_result = {
        let checkout = {
            // SAFETY: `SCHED_LOCK (1)` held; `table` and `processes` exclusively owned.
            let (table, processes) =
                unsafe { (&(*ctx.manager).table, &mut (*ctx.manager).processes) };
            if matches!(table.state(slice.pid), Ok(State::Exited(_)) | Err(_)) {
                return;
            }
            let Some(process) = processes[slice.slot].as_mut() else {
                return;
            };
            let Some(thread_idx) = process.find_thread_by_tid(slice.tid) else {
                return;
            };
            process.switch_thread(thread_idx);
            if event.vector == 128
                && process.syscall_trap.is_none()
                && process.frame.call().0 == rustic_abi::vm::VM_RUN
            {
                let _hw = HW_LOCK.lock();
                let _mem = MEM_LOCK.lock();
                // SAFETY: Locks `1, 4, 5` held in strict ascending order (`process`, `hw`, `vms`, `memory`).
                let (hw, vms, memory) =
                    unsafe { (&(*ctx.manager).hw, &mut (*ctx.manager).vms, &(*ctx.memory)) };
                match syscall::vm::begin_vm_run(process, slice.pid.0, hw, vms, memory) {
                    Ok(run) => {
                        process.threads[thread_idx].running_on = Some(cpu_id);
                        process.running_threads += 1;
                        Some(Ok((run, interrupts::ticks())))
                    }
                    Err(code) => Some(Err(code)),
                }
            } else {
                None
            }
        };

        match checkout {
            Some(Ok((mut run, vm_start_tick))) => {
                // Release `SCHED_LOCK` (`IF = 1`) while executing the guest vCPU slice so
                // sibling CPUs schedule/serve IPC unhindered and remote `VMCLEAR` IPIs run freely.
                drop(sched_guard);
                let exit_reason = syscall::vm::execute_vm_run(&mut run);
                sched_guard = SCHED_LOCK.lock();

                let _hw = HW_LOCK.lock();
                let _mem = MEM_LOCK.lock();
                // SAFETY: Locks `1, 4, 5` held in strict ascending order (`processes`, `vms`, `memory`).
                let (processes, vms, memory) = unsafe {
                    (
                        &mut (*ctx.manager).processes,
                        &mut (*ctx.manager).vms,
                        &mut *ctx.memory,
                    )
                };
                let Some(process) = processes[slice.slot].as_mut() else {
                    return;
                };
                let Some(thread_idx) = process.find_thread_by_tid(slice.tid) else {
                    return;
                };
                process.switch_thread(thread_idx);
                process.threads[thread_idx].running_on = None;
                process.running_threads = process.running_threads.saturating_sub(1);
                let vm_elapsed = interrupts::ticks().saturating_sub(vm_start_tick);
                if vm_elapsed > 0 {
                    process.cpu_ticks = process.cpu_ticks.saturating_add(vm_elapsed);
                    PER_CPU_BUSY_TICKS[cpu_id.min(MAX_TRACKED_CPUS - 1)]
                        .fetch_add(vm_elapsed, Ordering::Relaxed);
                }
                let ret =
                    syscall::vm::finish_vm_run(run, exit_reason, process, slice.pid.0, vms, memory);
                Some((rustic_abi::vm::VM_RUN, Action::Return(ret)))
            }
            Some(Err(code)) => Some((rustic_abi::vm::VM_RUN, Action::Return(code))),
            None => None,
        }
    };

    // 2c. Fast lock-free (`IF = 1`) path for hardware-only / atomic `CONTROL` ops
    // (`POWER_INFO`, `POWER_CONTROL`, `CPU_INFO`, `TPM_INFO`) so slow ACPI EC port
    // `0x66`/`0x62` polling never holds the 5 global kernel locks or stalls sibling CPUs.
    let hw_control_result = if vm_run_result.is_some() {
        None
    } else {
        let checkout = {
            // SAFETY: `SCHED_LOCK (1)` held; `table`, `processes`, and `session` exclusively owned.
            let (table, processes, session) = unsafe {
                (
                    &(*ctx.manager).table,
                    &mut (*ctx.manager).processes,
                    &(*ctx.manager).session,
                )
            };
            if matches!(table.state(slice.pid), Ok(State::Exited(_)) | Err(_)) {
                return;
            }
            let Some(process) = processes[slice.slot].as_mut() else {
                return;
            };
            let Some(thread_idx) = process.find_thread_by_tid(slice.tid) else {
                return;
            };
            process.switch_thread(thread_idx);
            if event.vector == 128
                && process.syscall_trap.is_none()
                && process.frame.call().0 == rustic_abi::runtime::CONTROL
                && slice.pid.0 != 0
                && slice.pid.0 == session.supervisor
            {
                let [address, length, reserved] = process.frame.arguments();
                if length == 64 && reserved == 0 {
                    let _mem = MEM_LOCK.lock();
                    // SAFETY: Locks `1, 5` held in strict ascending order (`process`, `memory`).
                    let memory = unsafe { &*ctx.memory };
                    let mut bytes = [0u8; 64];
                    if memory
                        .validate_buffer(&process.space, address, 64, true)
                        .is_ok()
                        && memory
                            .copy_from_user(&process.space, address, &mut bytes)
                            .is_ok()
                        && let Ok(words) = rustic_abi::runtime::decode(&bytes)
                        && rustic_abi::runtime::validate_control(words).is_ok()
                        && super::native::control::is_lockfree_hw_op(words[0])
                    {
                        process.threads[thread_idx].running_on = Some(cpu_id);
                        process.running_threads += 1;
                        Some((address, words))
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some((address, words)) = checkout {
            // Drop `SCHED_LOCK` (`IF = 1`) before executing ACPI EC / HWP / atomic queries.
            drop(sched_guard);
            let hw_outcome = super::native::control::execute_lockfree_hw_op(words);
            sched_guard = SCHED_LOCK.lock();

            let _mem = MEM_LOCK.lock();
            // SAFETY: Locks `1, 5` held in strict ascending order (`processes`, `memory`).
            let (processes, memory) = unsafe { (&mut (*ctx.manager).processes, &mut *ctx.memory) };
            let Some(process) = processes[slice.slot].as_mut() else {
                return;
            };
            let Some(thread_idx) = process.find_thread_by_tid(slice.tid) else {
                return;
            };
            process.switch_thread(thread_idx);
            process.threads[thread_idx].running_on = None;
            process.running_threads = process.running_threads.saturating_sub(1);
            let action = match hw_outcome {
                Ok(output) => {
                    let encoded = rustic_abi::runtime::encode(output);
                    match memory.copy_to_user(&process.space, address, &encoded) {
                        Ok(()) => Action::Return(64),
                        Err(_) => Action::Return(rustic_abi::runtime::Error::Address.code()),
                    }
                }
                Err(err) => Action::Return(err.code()),
            };
            Some((rustic_abi::runtime::CONTROL, action))
        } else {
            None
        }
    };

    // 3. Dispatch event acquiring ONLY the subsystem locks required by this vector/syscall
    // strictly in ascending LockLevel order (`1 -> 2 -> 3 -> 4 -> 5`).
    let (sysno, action) = if let Some(pair) = vm_run_result.or(hw_control_result) {
        pair
    } else {
        // SAFETY: `SCHED_LOCK (1)` held; `table`, `processes`, and `session` exclusively owned.
        let (table, processes, session) = unsafe {
            (
                &mut (*ctx.manager).table,
                &mut (*ctx.manager).processes,
                &mut (*ctx.manager).session,
            )
        };
        if matches!(table.state(slice.pid), Ok(State::Exited(_)) | Err(_)) {
            return;
        }
        let Some(process) = processes[slice.slot].as_mut() else {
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
            128 if process.syscall_trap.is_some() => {
                let outcome = {
                    let _mem = MEM_LOCK.lock();
                    // SAFETY: Locks `1, 5` held in strict ascending order (`process`, `memory`).
                    let memory = unsafe { &mut *ctx.memory };
                    manager::dispatch_syscall_trap(process, memory)
                };
                match outcome {
                    Ok(()) => Action::Resume,
                    Err(exit) => {
                        finish_under_sched(ctx, slice.pid, exit);
                        drop(sched_guard);
                        notify_runnable(cpu_id);
                        smp::resched_others();
                        return;
                    }
                }
            }
            128 if sysno == rustic_abi::runtime::CONTROL => {
                let _ipc = IPC_LOCK.lock();
                let _vmo = VMO_LOCK.lock();
                let _hw = HW_LOCK.lock();
                let _mem = MEM_LOCK.lock();
                // SAFETY: All 5 subsystem locks (`1..=5`) held in strict ascending order,
                // guaranteeing exclusive access to both `Manager` and `Memory`.
                let (manager, memory) = unsafe { (&mut *ctx.manager, &mut *ctx.memory) };
                manager.control(slice.pid, memory)
            }
            128 if (15..=19).contains(&sysno) => {
                let console = session.console;
                match sysno {
                    rustic_abi::runtime::CLOCK if process.frame.arguments() == [0; 3] => {
                        Action::Return(interrupts::ticks())
                    }
                    rustic_abi::runtime::WAIT_SET => {
                        let _ipc = IPC_LOCK.lock();
                        let _hw = HW_LOCK.lock();
                        let _mem = MEM_LOCK.lock();
                        // SAFETY: Locks `1, 2, 4, 5` held (`process`, `broker`, `hw`, `memory`).
                        let (broker, hw, memory) = unsafe {
                            (&(*ctx.manager).broker, &(*ctx.manager).hw, &mut *ctx.memory)
                        };
                        super::native::wait::dispatch(process, broker, hw, slice.pid.0, memory)
                    }
                    rustic_abi::runtime::CONSOLE_WRITE
                    | rustic_abi::runtime::CONSOLE_READ
                    | rustic_abi::runtime::CONSOLE_WAIT => {
                        let _mem = MEM_LOCK.lock();
                        // SAFETY: Locks `1, 5` held (`process`, `memory`).
                        let memory = unsafe { &mut *ctx.memory };
                        super::native::console::dispatch(
                            sysno,
                            process,
                            slice.pid.0,
                            console,
                            memory,
                        )
                    }
                    _ => Action::Return(rustic_abi::runtime::Error::Invalid.code()),
                }
            }
            128 => dispatch_fine_syscall(ctx, process, slice.pid.0, sysno),
            14 => {
                let _vmo = VMO_LOCK.lock();
                let _mem = MEM_LOCK.lock();
                // SAFETY: Locks `1, 3, 5` held (`processes`, `text_cache`, `memory`).
                let (text_cache, memory) =
                    unsafe { (&mut (*ctx.manager).text_cache, &mut *ctx.memory) };
                if manager::try_demand_page_parts(
                    processes,
                    text_cache,
                    slice.slot,
                    event.error,
                    event.address,
                    memory,
                ) {
                    Action::Resume
                } else {
                    finish_under_sched(
                        ctx,
                        slice.pid,
                        Exit::Fault {
                            vector: 14,
                            error: event.error,
                            address: event.address,
                        },
                    );
                    drop(sched_guard);
                    notify_runnable(cpu_id);
                    smp::resched_others();
                    return;
                }
            }
            vector => {
                finish_under_sched(
                    ctx,
                    slice.pid,
                    Exit::Fault {
                        vector,
                        error: event.error,
                        address: 0,
                    },
                );
                drop(sched_guard);
                notify_runnable(cpu_id);
                smp::resched_others();
                return;
            }
        };
        (sysno, action)
    };

    let mut wake_others = event.vector == 128 && matches!(sysno, 4 | 5 | 7 | 20 | 30 | 31 | 47);

    // 4. Commit action & release SMP process state under `SCHED_LOCK (1)`.
    let check_waiters = {
        // SAFETY: `SCHED_LOCK (1)` held.
        let (table, processes) =
            unsafe { (&mut (*ctx.manager).table, &mut (*ctx.manager).processes) };
        let process = processes[slice.slot]
            .as_mut()
            .expect("scheduled SMP process");
        match action {
            Action::Exit(code) => {
                finish_under_sched(ctx, slice.pid, Exit::Code(code));
                drop(sched_guard);
                notify_runnable(cpu_id);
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
            finish_under_sched(
                ctx,
                slice.pid,
                Exit::Fault {
                    vector: 13,
                    error: 0,
                    address: 0,
                },
            );
            drop(sched_guard);
            notify_runnable(cpu_id);
            smp::resched_others();
            return;
        }

        if table.state(slice.pid) == Ok(State::Running) {
            let still_running = process.running_threads > 0;
            let has_ready = process.has_ready_thread();
            if !still_running
                && !has_ready
                && let Some(waiter) = process.first_pending_thread()
            {
                process.switch_thread(waiter);
            }
            table
                .release_smp(slice.pid, still_running, has_ready)
                .expect("release SMP process state");
            if has_ready {
                wake_others = true;
            }
        }
        has_any_pending_waiter(table, processes)
    };

    if check_waiters {
        let _ipc = IPC_LOCK.lock();
        let _hw = HW_LOCK.lock();
        // SAFETY: Locks `1, 2, 4` held.
        let (table, processes, session, broker, block, hw) = unsafe {
            (
                &mut (*ctx.manager).table,
                &mut (*ctx.manager).processes,
                &(*ctx.manager).session,
                &(*ctx.manager).broker,
                &(*ctx.manager).block,
                &(*ctx.manager).hw,
            )
        };
        if manager::refresh_thread_waiters_parts(table, processes, session, broker, block, hw) {
            wake_others = true;
        }
        if waiters::refresh_waiters_parts(table, processes, session, broker, block, hw) {
            wake_others = true;
        }
    }

    // Release `SCHED_LOCK` before waking idle sibling CPUs.
    drop(sched_guard);
    if wake_others {
        notify_runnable(cpu_id);
    }
    // Lock-order-safe dynamic kernel heap expansion: zero locks are held here (`IF=1`),
    // so acquiring `MEM_LOCK (5)` -> `ALLOCATOR (6)` strictly obeys the lock hierarchy
    // and can never AB-BA deadlock with allocations inside `MEM_LOCK`.
    if Memory::kheap_needs_growth() {
        let _mem = MEM_LOCK.lock();
        // SAFETY: `MEM_LOCK (5)` exclusively serializes `memory`.
        let memory = unsafe { &mut *ctx.memory };
        let _ = memory.maybe_grow_kernel_heap();
    }
    let _ = interrupts::ticks();
}

/// Dispatches standard syscalls (`0..=64`) while holding `SCHED_LOCK (1)`,
/// acquiring only the minimal subsystem lock set required in ascending order.
fn dispatch_fine_syscall(
    ctx: &SharedContext,
    process: &mut super::record::Process,
    owner: u64,
    sysno: u64,
) -> Action {
    process.calls = process.calls.saturating_add(1);
    let (_, argument) = process.frame.call();
    match sysno {
        core_abi::QUERY => Action::Return(core_abi::VERSION),
        core_abi::GET_PID => Action::Return(owner),
        core_abi::EXIT => Action::Exit(argument),
        core_abi::REPORT if process.reports < 8 => {
            process.reports += 1;
            process.last_report = argument;
            Action::Return(0)
        }
        core_abi::REPORT => Action::Return(core_abi::QUOTA),
        core_abi::SET_SYSCALL_TRAP => Action::Return(syscall::set_syscall_trap(process)),
        4..=8 => {
            let _ipc = IPC_LOCK.lock();
            let _mem = MEM_LOCK.lock();
            // SAFETY: Locks `1, 2, 5` held (`process`, `broker`, `memory`).
            let (broker, memory) = unsafe { (&mut (*ctx.manager).broker, &mut *ctx.memory) };
            syscall::ipc::dispatch(sysno, process, broker, owner, memory)
        }
        9..=14 => {
            let _hw = HW_LOCK.lock();
            let _mem = MEM_LOCK.lock();
            // SAFETY: Locks `1, 4, 5` held (`process`, `block`, `memory`).
            let (block, memory) = unsafe { (&mut (*ctx.manager).block, &mut *ctx.memory) };
            syscall::block::dispatch(sysno, process, block, owner, memory)
        }
        21..=23 | 58 => {
            let _vmo = VMO_LOCK.lock();
            let _mem = MEM_LOCK.lock();
            // SAFETY: Locks `1, 3, 5` held (`process`, `vmos`, `memory`).
            let (vmos, memory) = unsafe { (&mut (*ctx.manager).vmos, &mut *ctx.memory) };
            syscall::memory::dispatch(sysno, process, owner, vmos, memory)
        }
        24..=29 => {
            let _ipc = IPC_LOCK.lock();
            let _vmo = VMO_LOCK.lock();
            let _mem = MEM_LOCK.lock();
            // SAFETY: Locks `1, 2, 3, 5` held (`process`, `broker`, `vmos`, `memory`).
            let (broker, vmos, memory) = unsafe {
                (
                    &mut (*ctx.manager).broker,
                    &mut (*ctx.manager).vmos,
                    &mut *ctx.memory,
                )
            };
            Action::Return(syscall::vmo::dispatch(
                sysno,
                process.frame.arguments(),
                owner,
                process.heap.used(),
                &mut process.space,
                broker,
                vmos,
                memory,
            ))
        }
        30..=35 | 46..=47 => {
            let _mem = MEM_LOCK.lock();
            // SAFETY: Locks `1, 5` held (`process`, `memory`).
            let memory = unsafe { &mut *ctx.memory };
            syscall::thread::dispatch(sysno, process, memory)
        }
        36..=43 | 48..=51 | 61..=62 | 64 => {
            let _hw = HW_LOCK.lock();
            let _mem = MEM_LOCK.lock();
            // SAFETY: Locks `1, 4, 5` held (`process`, `session`, `hw`, `mcfg`, `memory`).
            let (is_supervisor, hw, mcfg, memory) = unsafe {
                (
                    owner != 0 && owner == (*ctx.manager).session.supervisor,
                    &mut (*ctx.manager).hw,
                    &(*ctx.manager).mcfg,
                    &mut *ctx.memory,
                )
            };
            Action::Return(syscall::hw::dispatch(
                sysno,
                process,
                owner,
                is_supervisor,
                hw,
                mcfg,
                memory,
            ))
        }
        44..=45 => syscall::time::dispatch(sysno, process),
        52..=57 | 59 | 63 => {
            let _vmo = VMO_LOCK.lock();
            let _hw = HW_LOCK.lock();
            let _mem = MEM_LOCK.lock();
            // SAFETY: Locks `1, 3, 4, 5` held in strict ascending order (`process`, `vmos`, `hw`, `vms`, `memory`).
            let (vmos, hw, vms, memory) = unsafe {
                (
                    &mut (*ctx.manager).vmos,
                    &(*ctx.manager).hw,
                    &mut (*ctx.manager).vms,
                    &mut *ctx.memory,
                )
            };
            Action::Return(syscall::vm::dispatch(
                sysno, process, owner, vmos, hw, vms, memory,
            ))
        }
        _ => Action::Return(core_abi::NOT_SUPPORTED),
    }
}

/// Finishes a process while `SCHED_LOCK (1)` is already held by acquiring
/// `IPC_LOCK (2)` and `HW_LOCK (4)` in ascending order.
fn finish_under_sched(ctx: &SharedContext, pid: Pid, exit: Exit) {
    let _ipc = IPC_LOCK.lock();
    let _hw = HW_LOCK.lock();
    // SAFETY: Locks `1, 2, 4` held in strict ascending order.
    let (table, processes, session, broker, block, hw) = unsafe {
        (
            &mut (*ctx.manager).table,
            &mut (*ctx.manager).processes,
            &mut (*ctx.manager).session,
            &mut (*ctx.manager).broker,
            &mut (*ctx.manager).block,
            &(*ctx.manager).hw,
        )
    };
    let _ = manager::finish_parts(table, processes, session, broker, block, hw, pid, exit);
}

/// Convenience helper checking whether any `Pending` wait exists across active threads.
#[allow(dead_code)]
fn _pending_marker(_: Pending) {}
