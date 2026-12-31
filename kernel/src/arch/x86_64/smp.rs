// SPDX-License-Identifier: Apache-2.0
//! Multi-vCPU SMP bring-up, per-AP initialization, and TLB shootdown IPI barrier.
use super::{
    apic, fpu,
    interrupts::{
        self, Mask,
        dispatch::{self, VECTOR_PING, VECTOR_RESCHED, VECTOR_TLB_SHOOTDOWN},
        segments, table, user_cpu,
    },
    msr,
    percpu::{self, MAX_CPUS},
};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use limine::{mp::Cpu, response::MpResponse};
use rustic_kernel::sync::{MAX_SHOOTDOWN_SPINS, ShootdownBarrier};

const CR0_WP: u64 = 1 << 16;
const CR4_PGE: u64 = 1 << 7;
const CR4_UMIP: u64 = 1 << 11;
const CR4_SMEP: u64 = 1 << 20;
const CR4_SMAP: u64 = 1 << 21;
const EFER_NXE: u64 = 1 << 11;

const CPUID_7_EBX_SMEP: u32 = 1 << 7;
const CPUID_7_EBX_SMAP: u32 = 1 << 20;
const CPUID_7_ECX_UMIP: u32 = 1 << 2;

const AP_WORK_ITERS: u64 = 1_024;
const WAIT_TICKS: u64 = 200;
const TLB_FLUSH_ALL: u64 = u64::MAX;
const VMX_CLEAR_SENTINEL: u64 = u64::MAX - 1;

static KERNEL_CR3: AtomicU64 = AtomicU64::new(0);
static ONLINE_CPUS: AtomicUsize = AtomicUsize::new(1);
static CONCURRENT_WORK: AtomicU64 = AtomicU64::new(0);

static SHOOTDOWN_LOCK: AtomicBool = AtomicBool::new(false);
static SHOOTDOWN_BARRIER: ShootdownBarrier = ShootdownBarrier::new();
static SHOOTDOWN_ADDR: AtomicU64 = AtomicU64::new(TLB_FLUSH_ALL);
static VMCLEAR_PHYS: AtomicU64 = AtomicU64::new(0);
static SHOOTDOWN_TIMEOUTS: AtomicU64 = AtomicU64::new(0);
static AP_WORKER_FN: AtomicU64 = AtomicU64::new(0);
static AP_ACTIVE_MASK: AtomicU64 = AtomicU64::new(0);
static CPU_IDLE_MASK: AtomicU64 = AtomicU64::new(0);
static IDLE_WAKES: AtomicU64 = AtomicU64::new(0);

/// Return the number of online logical CPUs (1 before SMP bring-up).
pub(crate) fn online_cpus() -> usize {
    ONLINE_CPUS.load(Ordering::Acquire)
}

/// Return `true` while an SMP scheduler worker session is active on APs.
pub(crate) fn worker_active() -> bool {
    AP_WORKER_FN.load(Ordering::Acquire) != 0
}

/// Launch `worker(cpu_index)` on every online AP (`1..online_cpus()`).
///
/// The caller MUST pair this with [`stop_ap_workers`] before dropping any
/// stack-pinned state borrowed by `worker`.
pub(crate) fn start_ap_workers(worker: fn(usize)) {
    if online_cpus() <= 1 {
        return;
    }
    CPU_IDLE_MASK.store(0, Ordering::Release);
    AP_WORKER_FN.store(worker as usize as u64, Ordering::Release);
    apic::broadcast_ipi_others(VECTOR_RESCHED);
}

/// Signal all AP workers to stop and wait until every AP has exited its worker
/// function and parked back in its idle `hlt` loop.
pub(crate) fn stop_ap_workers() {
    AP_WORKER_FN.store(0, Ordering::Release);
    if online_cpus() <= 1 {
        return;
    }
    apic::broadcast_ipi_others(VECTOR_RESCHED);
    let mut spins = 0u32;
    while AP_ACTIVE_MASK.load(Ordering::Acquire) != 0 {
        spins = spins.wrapping_add(1);
        if spins.is_multiple_of(4096) {
            apic::broadcast_ipi_others(VECTOR_RESCHED);
        }
        core::hint::spin_loop();
    }
    CPU_IDLE_MASK.store(0, Ordering::Release);
}

/// Record whether logical CPU `cpu_index` (`0..MAX_CPUS`) is parked in `hlt`.
pub(crate) fn mark_cpu_idle(cpu_index: usize, idle: bool) {
    if cpu_index < MAX_CPUS {
        let bit = 1u64 << cpu_index;
        if idle {
            CPU_IDLE_MASK.fetch_or(bit, Ordering::AcqRel);
        } else {
            CPU_IDLE_MASK.fetch_and(!bit, Ordering::AcqRel);
        }
    }
}

/// Send targeted `VECTOR_RESCHED` IPIs only to sibling CPUs currently halted in `hlt`.
/// Returns the number of idle CPUs signaled.
pub(crate) fn wake_idle_cpus(sender_cpu: usize) -> u64 {
    let online = online_cpus();
    if online <= 1 {
        return 0;
    }
    let self_bit = if sender_cpu < MAX_CPUS {
        1u64 << sender_cpu
    } else {
        0
    };
    let targets = CPU_IDLE_MASK.load(Ordering::Acquire) & !self_bit;
    if targets == 0 {
        return 0;
    }
    let mut sent = 0u64;
    for cpu_idx in 0..online.min(MAX_CPUS) {
        if (targets & (1u64 << cpu_idx)) != 0
            && let Some(slot) = percpu::cpu(cpu_idx)
        {
            apic::send_ipi(slot.apic_id.load(Ordering::Acquire), VECTOR_RESCHED);
            sent += 1;
        }
    }
    if sent > 0 {
        IDLE_WAKES.fetch_add(sent, Ordering::Relaxed);
    }
    sent
}

/// Cumulative count of directed `VECTOR_RESCHED` wakeups sent to halted CPUs.
pub(crate) fn idle_wakes() -> u64 {
    IDLE_WAKES.load(Ordering::Relaxed)
}

/// Broadcast a reschedule IPI to all other online CPUs unconditionally.
pub(crate) fn resched_others() {
    if online_cpus() > 1 {
        apic::broadcast_ipi_others(VECTOR_RESCHED);
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct SmpReport {
    pub(crate) verified: bool,
    pub(crate) total_cpus: usize,
    pub(crate) online: usize,
    pub(crate) ping_acks: u64,
    pub(crate) tlb_shootdowns: u64,
    pub(crate) concurrent_work: u64,
}

/// Bring up all secondary CPUs reported by Limine, verify concurrent per-CPU work,
/// and exercise real directed ping (`0xFD`) and broadcast TLB shootdown (`0xFE`) IPIs.
pub(crate) fn bring_up(
    kernel_cr3: u64,
    mp: &'static MpResponse,
) -> Result<SmpReport, &'static str> {
    if kernel_cr3 == 0 {
        return Err("invalid_kernel_cr3");
    }
    KERNEL_CR3.store(kernel_cr3, Ordering::Release);
    ONLINE_CPUS.store(1, Ordering::Release);
    CONCURRENT_WORK.store(0, Ordering::Release);

    let bsp_apic = mp.bsp_lapic_id();
    percpu::set_bsp_apic_id(bsp_apic);

    let cpus = mp.cpus();
    let total_cpus = cpus.len();
    let mut started_aps = 0usize;
    let mut ap_apic_ids = [0u32; MAX_CPUS];

    for cpu in cpus {
        if cpu.lapic_id == bsp_apic {
            continue;
        }
        let cpu_index = 1 + started_aps;
        if cpu_index >= MAX_CPUS {
            break;
        }
        ap_apic_ids[started_aps] = cpu.lapic_id;
        cpu.extra.store(cpu_index as u64, Ordering::Release);
        cpu.goto_address.write(ap_entry);
        started_aps += 1;
    }

    let expected_online = 1 + started_aps;
    let deadline = interrupts::ticks().saturating_add(WAIT_TICKS);
    let mut bsp_iters = 0u64;
    while ONLINE_CPUS.load(Ordering::Acquire) < expected_online || !all_aps_worked(started_aps) {
        if bsp_iters < AP_WORK_ITERS {
            CONCURRENT_WORK.fetch_add(1, Ordering::Relaxed);
            if let Some(local) = percpu::current() {
                local.work_done.fetch_add(1, Ordering::Relaxed);
            }
            bsp_iters += 1;
        }
        if interrupts::ticks() >= deadline {
            break;
        }
        core::hint::spin_loop();
    }
    while bsp_iters < AP_WORK_ITERS {
        CONCURRENT_WORK.fetch_add(1, Ordering::Relaxed);
        if let Some(local) = percpu::current() {
            local.work_done.fetch_add(1, Ordering::Relaxed);
        }
        bsp_iters += 1;
    }

    let online = ONLINE_CPUS.load(Ordering::Acquire);
    let ping_acks = if started_aps > 0 && online == expected_online {
        let before = dispatch::PING_ACKS.load(Ordering::Acquire);
        let expected = before + started_aps as u64;
        for &target_apic in &ap_apic_ids[..started_aps] {
            apic::send_ipi(target_apic, VECTOR_PING);
        }
        let ipi_deadline = interrupts::ticks().saturating_add(WAIT_TICKS);
        while dispatch::PING_ACKS.load(Ordering::Acquire) < expected {
            if interrupts::ticks() >= ipi_deadline {
                break;
            }
            core::hint::spin_loop();
        }
        dispatch::PING_ACKS
            .load(Ordering::Acquire)
            .saturating_sub(before)
    } else {
        0
    };

    let tlb_shootdowns = if started_aps > 0 && online == expected_online {
        let page_va = core::ptr::addr_of!(ONLINE_CPUS) as u64 & !0xfff;
        tlb_shootdown(Some(page_va)) + tlb_shootdown(None)
    } else {
        0
    };

    let concurrent_work = CONCURRENT_WORK.load(Ordering::Acquire);
    let per_ap_ok = (1..=started_aps).all(|idx| {
        percpu::cpu(idx).is_some_and(|slot| {
            slot.online.load(Ordering::Acquire)
                && slot.cpu_id.load(Ordering::Acquire) == idx as u32
                && slot.apic_id.load(Ordering::Acquire) == ap_apic_ids[idx - 1]
                && slot.work_done.load(Ordering::Acquire) >= AP_WORK_ITERS
                && slot.ping_ipis.load(Ordering::Acquire) >= 1
                && slot.tlb_shootdowns.load(Ordering::Acquire) >= 2
        })
    });

    let verified = total_cpus >= 2
        && online == expected_online
        && online == total_cpus.min(MAX_CPUS)
        && started_aps >= 1
        && concurrent_work >= AP_WORK_ITERS * expected_online as u64
        && ping_acks >= started_aps as u64
        && tlb_shootdowns >= (started_aps as u64) * 2
        && per_ap_ok;

    Ok(SmpReport {
        verified,
        total_cpus,
        online,
        ping_acks,
        tlb_shootdowns,
        concurrent_work,
    })
}

fn all_aps_worked(started_aps: usize) -> bool {
    (1..=started_aps).all(|idx| {
        percpu::cpu(idx).is_some_and(|slot| slot.work_done.load(Ordering::Acquire) >= AP_WORK_ITERS)
    })
}

/// Cumulative count of synchronous TLB/`VMCLEAR` shootdowns that hit the bounded
/// tick/spin cap before every remote CPU acknowledged.
#[allow(dead_code)] // Exposed for SMP diagnostics and uptime telemetry.
pub(crate) fn shootdown_timeouts() -> u64 {
    SHOOTDOWN_TIMEOUTS.load(Ordering::Relaxed)
}

fn current_cpu_index() -> usize {
    percpu::current()
        .map(|slot| slot.cpu_id.load(Ordering::Relaxed) as usize)
        .unwrap_or(0)
}

/// Acquires `SHOOTDOWN_LOCK` while servicing any pending remote shootdown targeted at
/// this CPU inline, so two CPUs entering `tlb_shootdown` / `vmclear_remote_cpus` with
/// `IF=0` can never AB-BA deadlock waiting on each other's IPI acknowledgment.
fn acquire_shootdown_lock() {
    while SHOOTDOWN_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        let _ = service_pending_shootdown();
        core::hint::spin_loop();
    }
}

/// Broadcasts a shootdown payload already written to `SHOOTDOWN_ADDR`/`VMCLEAR_PHYS`,
/// waits with both a tick deadline and a hard `MAX_SHOOTDOWN_SPINS` pause cap, and
/// clears any unacked bits before returning the exact acknowledgment count.
fn broadcast_and_wait_shootdown(target_mask: u16) -> u64 {
    let generation = SHOOTDOWN_BARRIER.arm(target_mask);
    apic::broadcast_ipi_others(VECTOR_TLB_SHOOTDOWN);
    let deadline = interrupts::ticks().saturating_add(WAIT_TICKS);
    let mut spins = 0u32;
    while !SHOOTDOWN_BARRIER.is_complete() {
        if interrupts::ticks() >= deadline || spins >= MAX_SHOOTDOWN_SPINS {
            break;
        }
        spins = spins.wrapping_add(1);
        core::hint::spin_loop();
    }
    let (acks, timed_out) = SHOOTDOWN_BARRIER.finish(generation, target_mask);
    if timed_out {
        SHOOTDOWN_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
    }
    acks
}

/// Broadcast a synchronous TLB shootdown IPI (`0xFE`) to all other online CPUs.
///
/// Passing `Some(va)` executes `invlpg [va]` on each remote CPU; passing `None`
/// forces a full non-global TLB flush via `CR3` reload. Returns the ack count.
pub(crate) fn tlb_shootdown(address: Option<u64>) -> u64 {
    let online = ONLINE_CPUS.load(Ordering::Acquire);
    let target_mask = ShootdownBarrier::target_mask(online, current_cpu_index());
    if target_mask == 0 {
        return 0;
    }
    acquire_shootdown_lock();
    VMCLEAR_PHYS.store(0, Ordering::Release);
    SHOOTDOWN_ADDR.store(address.unwrap_or(TLB_FLUSH_ALL), Ordering::Release);
    let acks = broadcast_and_wait_shootdown(target_mask);
    SHOOTDOWN_LOCK.store(false, Ordering::Release);
    acks
}

/// Broadcast a synchronous remote `VMCLEAR` shootdown IPI (`0xFE`) to all other online CPUs
/// so any CPU caching `vmcs_phys` flushes and clears it before migration or frame teardown.
pub(crate) fn vmclear_remote_cpus(vmcs_phys: u64) {
    if vmcs_phys == 0 {
        return;
    }
    let online = ONLINE_CPUS.load(Ordering::Acquire);
    let target_mask = ShootdownBarrier::target_mask(online, current_cpu_index());
    if target_mask == 0 {
        return;
    }
    acquire_shootdown_lock();
    VMCLEAR_PHYS.store(vmcs_phys, Ordering::Release);
    SHOOTDOWN_ADDR.store(VMX_CLEAR_SENTINEL, Ordering::Release);
    let _ = broadcast_and_wait_shootdown(target_mask);
    VMCLEAR_PHYS.store(0, Ordering::Release);
    SHOOTDOWN_LOCK.store(false, Ordering::Release);
}

/// Services a pending TLB invalidation or remote `VMCLEAR` targeted at the calling CPU,
/// whether invoked from the `VECTOR_TLB_SHOOTDOWN` ISR or polled inline while spinning
/// with interrupts disabled (`IF=0`). Returns `true` if a pending request was acknowledged.
pub(crate) fn service_pending_shootdown() -> bool {
    if ONLINE_CPUS.load(Ordering::Relaxed) <= 1 || SHOOTDOWN_BARRIER.is_complete() {
        return false;
    }
    let Some(cpu) = percpu::current() else {
        return false;
    };
    let cpu_idx = cpu.cpu_id.load(Ordering::Relaxed) as usize;
    if SHOOTDOWN_BARRIER.pending_for(cpu_idx).is_none() {
        return false;
    }
    let _mask = Mask::acquire();
    let Some(generation) = SHOOTDOWN_BARRIER.pending_for(cpu_idx) else {
        return false;
    };
    let address = SHOOTDOWN_ADDR.load(Ordering::Acquire);
    let vmclear_phys = if address == VMX_CLEAR_SENTINEL {
        VMCLEAR_PHYS.load(Ordering::Acquire)
    } else {
        0
    };
    // Confirm the generation has not timed out and rolled over before executing the payload.
    if SHOOTDOWN_BARRIER.pending_for(cpu_idx) != Some(generation) {
        return false;
    }
    if address == VMX_CLEAR_SENTINEL {
        if vmclear_phys != 0 {
            super::vmx::clear_if_loaded_on_current_cpu(vmclear_phys);
        }
    } else if address == TLB_FLUSH_ALL {
        let cr3: u64;
        // SAFETY: Ring 0, IF=0; reloading the active CR3 flushes all non-global
        // TLB entries without altering the active kernel address space.
        unsafe {
            core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
            core::arch::asm!("mov cr3, {}", in(reg) cr3, options(nostack));
        }
    } else {
        // SAFETY: Ring 0, IF=0; `invlpg` invalidates any cached translation for
        // `address` on the calling CPU and never faults even if unmapped.
        unsafe {
            core::arch::asm!("invlpg [{}]", in(reg) address, options(nostack, preserves_flags));
        }
    }
    if SHOOTDOWN_BARRIER.acknowledge(cpu_idx, generation) {
        cpu.tlb_shootdowns.fetch_add(1, Ordering::Relaxed);
        dispatch::SHOOTDOWN_ACKS.fetch_add(1, Ordering::Release);
        true
    } else {
        false
    }
}

/// Execute the pending TLB invalidation or remote `VMCLEAR` requested by the current shootdown IPI.
pub(crate) fn handle_tlb_shootdown_ipi() {
    let _ = service_pending_shootdown();
}

/// Enable `EFER.NXE`, `CR0.WP`, clear `CR4.PGE`, and mirror BSP CPU hardening
/// (`CR4.SMEP`, `CR4.SMAP`, `CR4.UMIP`) on an AP before switching to the BSP's
/// owned kernel page tables (which set NX on non-code pages).
///
/// # Safety
/// Calling AP executes at ring 0 with IF=0; BSP already validated CPU NX support.
unsafe fn configure_ap_paging_protection() {
    super::memory::program_pat();
    let bsp = super::memory::hardening_status();
    let (ap_smep, ap_smap, ap_umip) = if core::arch::x86_64::__cpuid(0).eax >= 7 {
        let leaf7 = core::arch::x86_64::__cpuid_count(7, 0);
        (
            bsp.smep && (leaf7.ebx & CPUID_7_EBX_SMEP) != 0,
            bsp.smap && (leaf7.ebx & CPUID_7_EBX_SMAP) != 0,
            bsp.umip && (leaf7.ecx & CPUID_7_ECX_UMIP) != 0,
        )
    } else {
        (false, false, false)
    };
    let mut cr4_hardening = 0u64;
    if ap_smep {
        cr4_hardening |= CR4_SMEP;
    }
    if ap_smap {
        cr4_hardening |= CR4_SMAP;
    }
    if ap_umip {
        cr4_hardening |= CR4_UMIP;
    }
    let cr4: u64;
    let cr0: u64;
    // SAFETY: Ring-0 AP startup with IF=0. BSP already confirmed NX support and
    // 4-level non-PCID paging; enabling EFER.NXE before loading `KERNEL_CR3`
    // ensures NX bits in the shared kernel page tables never cause RSVD #PF.
    // Supported SMEP/SMAP/UMIP bits were confirmed on both BSP and this AP.
    unsafe {
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        let next_cr4 = (cr4 & !CR4_PGE) | cr4_hardening;
        core::arch::asm!("mov cr4, {}", in(reg) next_cr4, options(nostack));
        if ap_smap {
            // Ensure RFLAGS.AC is cleared so SMAP enforcement is active immediately.
            core::arch::asm!("clac", options(nomem, nostack));
        }
        let efer = msr::read(msr::IA32_EFER);
        msr::write(msr::IA32_EFER, efer | EFER_NXE);
        core::arch::asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mov cr0, {}", in(reg) (cr0 | CR0_WP), options(nostack));
    }
}

/// Entry point for every secondary CPU launched via Limine `MpRequest`.
///
/// # Safety
/// Invoked directly by Limine's AP trampoline in 64-bit ring 0 with IF=0, a
/// higher-half stack, and `cpu.extra` populated with a unique `1..MAX_CPUS` ID.
unsafe extern "C" fn ap_entry(cpu: &Cpu) -> ! {
    let cpu_index = cpu.extra.load(Ordering::Acquire) as usize;
    let lapic_id = cpu.lapic_id;
    let kernel_cr3 = KERNEL_CR3.load(Ordering::Acquire);
    assert!(
        kernel_cr3 != 0 && (1..MAX_CPUS).contains(&cpu_index),
        "invalid AP startup parameters"
    );

    // SAFETY: Unique AP at ring 0 with IF=0. `configure_ap_paging_protection`
    // enables NXE/WP/!PGE before switching CR3 to the BSP's owned kernel page
    // tables (which preserve Limine's higher-half AP stack and map LAPIC MMIO).
    // Per-CPU GDT/TSS, shared IDT, per-CPU GS base, SYSCALL MSRs, FPU/SSE, and
    // Local APIC are initialized strictly in order before enabling interrupts.
    unsafe {
        configure_ap_paging_protection();
        core::arch::asm!("mov cr3, {}", in(reg) kernel_cr3, options(nostack));
        segments::initialize_ap(cpu_index);
        table::load_idt();
        percpu::initialize_ap(cpu_index, lapic_id);
        user_cpu::initialize();
        fpu::enable_hardware();
    }
    assert!(super::memory::pat_programmed(), "AP PAT layout");
    apic::enable_local();
    assert_eq!(
        apic::lapic_id(),
        lapic_id,
        "AP hardware LAPIC ID disagrees with Limine MP entry"
    );

    ONLINE_CPUS.fetch_add(1, Ordering::Release);
    for _ in 0..AP_WORK_ITERS {
        CONCURRENT_WORK.fetch_add(1, Ordering::Relaxed);
        if let Some(local) = percpu::current() {
            local.work_done.fetch_add(1, Ordering::Release);
        }
    }

    // SAFETY: AP GDT, TSS, IDT, per-CPU state, and Local APIC are initialized;
    // enter the idle/worker dispatch loop with atomic `cli -> check -> sti; hlt`
    // so zero `start_ap_workers` or `VECTOR_RESCHED` wakeups are ever lost.
    let bit = 1u64 << cpu_index;
    loop {
        let fn_addr = AP_WORKER_FN.load(Ordering::Acquire);
        if fn_addr != 0 {
            AP_ACTIVE_MASK.fetch_or(bit, Ordering::AcqRel);
            // Re-check after publishing active bit so `stop_ap_workers` cannot race past us.
            let active_fn = AP_WORKER_FN.load(Ordering::Acquire);
            if active_fn != 0 {
                // SAFETY: `active_fn` was stored by `start_ap_workers` from a valid `fn(usize)`.
                let worker: fn(usize) = unsafe { core::mem::transmute(active_fn as usize) };
                // SAFETY: AP state is initialized; enable IF before entering the scheduler worker.
                unsafe { core::arch::asm!("sti", options(nostack)) };
                worker(cpu_index);
            }
            CPU_IDLE_MASK.fetch_and(!bit, Ordering::AcqRel);
            AP_ACTIVE_MASK.fetch_and(!bit, Ordering::AcqRel);
            continue;
        }
        // SAFETY: Ring 0 idle wait; checking `AP_WORKER_FN` with IF=0 followed by
        // `sti; hlt` leverages the x86 interrupt shadow so an IPI arriving right
        // before `hlt` still wakes this AP immediately.
        unsafe {
            core::arch::asm!("cli", options(nostack));
            if AP_WORKER_FN.load(Ordering::Acquire) == 0 {
                core::arch::asm!("sti", "hlt", options(nomem, nostack));
            } else {
                core::arch::asm!("sti", options(nostack));
            }
        }
    }
}
