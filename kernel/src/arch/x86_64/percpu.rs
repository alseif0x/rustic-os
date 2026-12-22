// SPDX-License-Identifier: Apache-2.0
//! Per-CPU local state anchored in `IA32_KERNEL_GS_BASE` for `SYSCALL` entry.
use super::msr;

#[repr(C)]
pub(crate) struct CpuLocal {
    pub kernel_rsp: u64,
    pub user_rsp_scratch: u64,
    pub cpu_id: u32,
    pub apic_id: u32,
}

const _: () = assert!(core::mem::offset_of!(CpuLocal, kernel_rsp) == 0);
const _: () = assert!(core::mem::offset_of!(CpuLocal, user_rsp_scratch) == 8);
const _: () = assert!(core::mem::offset_of!(CpuLocal, cpu_id) == 16);
const _: () = assert!(core::mem::offset_of!(CpuLocal, apic_id) == 20);
const _: () = assert!(core::mem::size_of::<CpuLocal>() == 24);

static mut BSP: CpuLocal = CpuLocal {
    kernel_rsp: 0,
    user_rsp_scratch: 0,
    cpu_id: 0,
    apic_id: 0,
};

/// Initialize the bootstrap CPU's `CpuLocal` record and GS base MSRs.
///
/// `IA32_GS_BASE` (and `IA32_FS_BASE`) are zeroed so ring 3 sees zero, while
/// `IA32_KERNEL_GS_BASE` points to `BSP` so `swapgs` on `SYSCALL` entry loads
/// `BSP` into `gs:`.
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
    let base = core::ptr::addr_of!(BSP) as u64;
    // SAFETY: Unique bootstrap owner with IF=0; `BSP` has `'static` lifetime and
    // no references to it escape. FS/GS base MSRs always exist in x86_64 long mode.
    unsafe {
        core::ptr::addr_of_mut!(BSP.kernel_rsp).write(kernel_rsp);
        core::ptr::addr_of_mut!(BSP.user_rsp_scratch).write(0);
        msr::write(msr::IA32_FS_BASE, 0);
        msr::write(msr::IA32_GS_BASE, 0);
        msr::write(msr::IA32_KERNEL_GS_BASE, base);
    }
}
