// SPDX-License-Identifier: Apache-2.0
//! Per-CPU local state anchored in `IA32_KERNEL_GS_BASE` for `SYSCALL` entry and SMP IPIs.
use super::msr;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

pub(crate) const MAX_CPUS: usize = 16;

#[repr(C, align(64))]
pub(crate) struct CpuLocal {
    pub kernel_rsp: AtomicU64,
    pub user_rsp_scratch: AtomicU64,
    pub cpu_id: AtomicU32,
    pub apic_id: AtomicU32,
    pub online: AtomicBool,
    pub ping_ipis: AtomicU64,
    pub tlb_shootdowns: AtomicU64,
    pub work_done: AtomicU64,
    pub active_exchange: AtomicU64,
    pub user_slices: AtomicU64,
    pub idle_halts: AtomicU64,
    pub lock_order: rustic_kernel::sync::LockOrderState,
}

impl CpuLocal {
    const fn empty() -> Self {
        Self {
            kernel_rsp: AtomicU64::new(0),
            user_rsp_scratch: AtomicU64::new(0),
            cpu_id: AtomicU32::new(0),
            apic_id: AtomicU32::new(0),
            online: AtomicBool::new(false),
            ping_ipis: AtomicU64::new(0),
            tlb_shootdowns: AtomicU64::new(0),
            work_done: AtomicU64::new(0),
            active_exchange: AtomicU64::new(0),
            user_slices: AtomicU64::new(0),
            idle_halts: AtomicU64::new(0),
            lock_order: rustic_kernel::sync::LockOrderState::new(),
        }
    }
}

const _: () = assert!(core::mem::offset_of!(CpuLocal, kernel_rsp) == 0);
const _: () = assert!(core::mem::offset_of!(CpuLocal, user_rsp_scratch) == 8);
const _: () = assert!(core::mem::offset_of!(CpuLocal, cpu_id) == 16);
const _: () = assert!(core::mem::offset_of!(CpuLocal, apic_id) == 20);
const _: () = assert!(core::mem::align_of::<CpuLocal>() == 64);

static CPUS: [CpuLocal; MAX_CPUS] = [const { CpuLocal::empty() }; MAX_CPUS];

/// Initialize the bootstrap CPU's `CpuLocal` record and GS base MSRs.
///
/// `IA32_GS_BASE` (and `IA32_FS_BASE`) are zeroed so ring 3 sees zero, while
/// `IA32_KERNEL_GS_BASE` points to `CPUS[0]` so `swapgs` on `SYSCALL` entry loads
/// `CPUS[0]` into `gs:`.
///
/// # Safety
/// Called once on the unique bootstrap CPU at ring 0 with IF=0, after the owned
/// GDT is loaded and before `EFER.SCE` enables `SYSCALL`. `kernel_rsp` must be a
/// canonical, 16-byte aligned top-of-stack address that remains mapped forever.
pub(crate) unsafe fn initialize(kernel_rsp: u64) {
    assert_eq!(
        kernel_rsp & 15,
        0,
        "per-CPU kernel stack must be 16-byte aligned"
    );
    let slot = &CPUS[0];
    slot.kernel_rsp.store(kernel_rsp, Ordering::Release);
    slot.user_rsp_scratch.store(0, Ordering::Release);
    slot.cpu_id.store(0, Ordering::Release);
    slot.apic_id.store(0, Ordering::Release);
    slot.online.store(true, Ordering::Release);
    let base = core::ptr::from_ref(slot) as u64;
    // SAFETY: Unique bootstrap owner with IF=0; `CPUS[0]` has `'static` lifetime
    // and FS/GS base MSRs always exist in x86_64 long mode.
    unsafe {
        msr::write(msr::IA32_FS_BASE, 0);
        msr::write(msr::IA32_GS_BASE, 0);
        msr::write(msr::IA32_KERNEL_GS_BASE, base);
    }
}

/// Record the BSP's hardware Local APIC ID once LAPIC / Limine MP reports it.
pub(crate) fn set_bsp_apic_id(apic_id: u32) {
    CPUS[0].apic_id.store(apic_id, Ordering::Release);
}

/// Configure `CpuLocal.kernel_rsp` for CPU `cpu_index` (called from `segments::initialize_ap`).
pub(crate) fn set_kernel_rsp(cpu_index: usize, kernel_rsp: u64) {
    assert!(cpu_index < MAX_CPUS, "cpu_index out of range");
    assert_eq!(
        kernel_rsp & 15,
        0,
        "per-CPU kernel stack must be 16-byte aligned"
    );
    CPUS[cpu_index]
        .kernel_rsp
        .store(kernel_rsp, Ordering::Release);
}

/// Initialize an application processor's `CpuLocal` record and GS base MSRs.
///
/// Preserves `kernel_rsp` configured by `segments::initialize_ap(cpu_index)`.
///
/// # Safety
/// Called once on the AP uniquely assigned `cpu_index` (`1..MAX_CPUS`) at ring 0
/// with IF=0, after `segments::initialize_ap(cpu_index)` and before `SYSCALL` or
/// interrupts are enabled on this AP.
pub(crate) unsafe fn initialize_ap(cpu_index: usize, apic_id: u32) {
    assert!(
        (1..MAX_CPUS).contains(&cpu_index),
        "AP cpu_index out of range"
    );
    let slot = &CPUS[cpu_index];
    let kernel_rsp = slot.kernel_rsp.load(Ordering::Acquire);
    assert!(
        kernel_rsp != 0 && kernel_rsp.is_multiple_of(16),
        "AP kernel_rsp must be configured and 16-byte aligned before percpu::initialize_ap"
    );
    slot.user_rsp_scratch.store(0, Ordering::Release);
    slot.cpu_id.store(cpu_index as u32, Ordering::Release);
    slot.apic_id.store(apic_id, Ordering::Release);
    slot.online.store(true, Ordering::Release);
    let base = core::ptr::from_ref(slot) as u64;
    // SAFETY: Unique AP owner for `cpu_index` with IF=0; `CPUS[cpu_index]` has
    // `'static` lifetime and FS/GS base MSRs always exist in x86_64 long mode.
    unsafe {
        msr::write(msr::IA32_FS_BASE, 0);
        msr::write(msr::IA32_GS_BASE, 0);
        msr::write(msr::IA32_KERNEL_GS_BASE, base);
    }
}

/// Return the calling CPU's `CpuLocal` slot via `IA32_KERNEL_GS_BASE`.
pub(crate) fn current() -> Option<&'static CpuLocal> {
    // SAFETY: Ring-0 caller; `IA32_KERNEL_GS_BASE` always exists in x86_64 long mode
    // and holds `&CPUS[cpu_id]` outside the brief IF=0 `swapgs` window in `entry.S`.
    let base = unsafe { msr::read(msr::IA32_KERNEL_GS_BASE) } as usize;
    let start = CPUS.as_ptr() as usize;
    let stride = core::mem::size_of::<CpuLocal>();
    let offset = base.checked_sub(start)?;
    if !offset.is_multiple_of(stride) {
        return None;
    }
    CPUS.get(offset / stride)
}

/// Return a specific CPU's `CpuLocal` slot by logical CPU index.
pub(crate) fn cpu(index: usize) -> Option<&'static CpuLocal> {
    CPUS.get(index)
}
