// SPDX-License-Identifier: Apache-2.0
//! Ring-0 AMD-V (`SVM` + `VMCB` + 4-level `NPT`) hypervisor coordinator (`M78`).
//!
//! Probes live AMD SVM capabilities safely via `CPUID` and `MSR_VM_CR` (returning
//! immediately on non-AMD CPUs without touching any AMD-specific MSR) and executes
//! bounded guest slices via `VMRUN` with full host `FS/GS/TR/LDTR` + `SYSCALL` MSR
//! preservation and zero dynamic frame leaks.

pub(crate) mod npt;
mod vmenter;

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU64, Ordering, compiler_fence};

use rustic_abi::vm::{
    CAP_IOMMU, CAP_IRQ_INJECT, CAP_NPT, CAP_PCI_IRQ_FORWARD, CAP_SVM, CAP_UNRESTRICTED_GUEST,
    EXIT_ENTRY_FAILED, VmVcpuState,
};
use rustic_kernel::{
    memory::PAGE_SIZE,
    vm::{
        EPT_ADDR_MASK,
        svm::{
            EFER_SVME, TLB_CTRL_FLUSH_ASID, VMCB_IOPM_BASE_PA, VMCB_MSRPM_BASE_PA, VMCB_SIZE,
            VMCB_TLB_CONTROL, populate_vmcb_slice, read_back_vmcb_slice, write_vmcb_u64,
        },
    },
};

use super::{interrupts::Mask, iommu, msr, percpu};
use vmenter::{SvmGuestGprs, lgdt, lidt, read_cr3, run_guest, sgdt, sidt, vmload, vmsave};

// AMD64 APM Vol 2 SVM MSRs and compatibility-mode SYSCALL target MSR.
const MSR_VM_CR: u32 = 0xC001_0114;
const MSR_VM_HSAVE_PA: u32 = 0xC001_0117;
const IA32_CSTAR: u32 = 0xC000_0083;
const VM_CR_SVMDIS: u64 = 1 << 4;

// Little-endian `(EBX, EDX, ECX)` signature for `"AuthenticAMD"` from `CPUID.0000_0000H`.
const AMD_VENDOR_EBX: u32 = 0x6874_7541;
const AMD_VENDOR_EDX: u32 = 0x6974_6E65;
const AMD_VENDOR_ECX: u32 = 0x444D_4163;

/// Read-only 12 KiB I/O Permission Map with every port bit set so all guest `IN`/`OUT`
/// instructions intercept cleanly with `VMEXIT_IOIO` without dynamic frame allocations.
#[repr(C, align(4096))]
struct AlignedIopm([u8; 3 * VMCB_SIZE]);

/// Read-only 8 KiB MSR Permission Map with every MSR bit set so guest `RDMSR`/`WRMSR`
/// instructions cannot mutate host MSRs and exit cleanly with `VMEXIT_MSR`.
#[repr(C, align(4096))]
struct AlignedMsrpm([u8; 2 * VMCB_SIZE]);

static SVM_IOPM: AlignedIopm = AlignedIopm([0xFF; 3 * VMCB_SIZE]);
static SVM_MSRPM: AlignedMsrpm = AlignedMsrpm([0xFF; 2 * VMCB_SIZE]);

#[repr(C, align(4096))]
struct AlignedPage([u8; VMCB_SIZE]);

/// Per-CPU 4 KiB host-state `VMSAVE`/`VMLOAD` scratch page for preserving host
/// `FS/GS/TR/LDTR` and `SYSCALL`/`SYSENTER` registers across guest `VMRUN`.
struct PerCpuHostVmcb(UnsafeCell<AlignedPage>);

// SAFETY: Each `HOST_VMCBS[cpu_idx]` slot is accessed exclusively by logical CPU `cpu_idx`
// while maskable interrupts are disabled (`Mask::acquire()`); no concurrent cross-CPU access.
unsafe impl Sync for PerCpuHostVmcb {}

impl PerCpuHostVmcb {
    const fn zeroed() -> Self {
        Self(UnsafeCell::new(AlignedPage([0u8; VMCB_SIZE])))
    }
}

static HOST_VMCBS: [PerCpuHostVmcb; percpu::MAX_CPUS] =
    [const { PerCpuHostVmcb::zeroed() }; percpu::MAX_CPUS];

/// Last `npt_root_phys` executed on each CPU under ASID `1`, forcing a TLB flush on VM switch.
static LAST_NPT_ROOT: [AtomicU64; percpu::MAX_CPUS] =
    [const { AtomicU64::new(0) }; percpu::MAX_CPUS];

/// Hardware AMD-V (`SVM` + `NPT`) capabilities probed live via `CPUID` and `MSR_VM_CR`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SvmCaps {
    pub svm: bool,
    pub npt: bool,
    pub nrip_save: bool,
    pub flush_by_asid: bool,
    pub locked_off: bool,
}

fn cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let eax: u32;
    let ebx: u32;
    let ecx: u32;
    let edx: u32;
    // SAFETY: `cpuid` is architecturally present on all x86_64 CPUs; `rbx` is preserved on
    // the stack because LLVM reserves `rbx` on x86_64 targets.
    unsafe {
        core::arch::asm!(
            "push rbx",
            "cpuid",
            "mov {ebx_out:e}, ebx",
            "pop rbx",
            inout("eax") leaf => eax,
            ebx_out = out(reg) ebx,
            inout("ecx") subleaf => ecx,
            out("edx") edx,
            options(preserves_flags),
        );
    }
    (eax, ebx, ecx, edx)
}

/// Probes live AMD-V (`SVM` + `NPT`) capabilities safely.
///
/// Immediately returns [`SvmCaps::default()`] on Intel or non-SVM CPUs without executing
/// `RDMSR` on any AMD-specific MSR.
pub(crate) fn probe_caps() -> SvmCaps {
    let (_, ebx, ecx, edx) = cpuid(0, 0);
    if ebx != AMD_VENDOR_EBX || edx != AMD_VENDOR_EDX || ecx != AMD_VENDOR_ECX {
        return SvmCaps::default();
    }
    let (max_ext, _, _, _) = cpuid(0x8000_0000, 0);
    if max_ext < 0x8000_000A {
        return SvmCaps::default();
    }
    let (_, _, ext_ecx, _) = cpuid(0x8000_0001, 0);
    let svm = (ext_ecx & (1 << 2)) != 0;
    if !svm {
        return SvmCaps::default();
    }
    let (_, _, _, svm_edx) = cpuid(0x8000_000A, 0);
    let npt = (svm_edx & (1 << 0)) != 0;
    let nrip_save = (svm_edx & (1 << 3)) != 0;
    let flush_by_asid = (svm_edx & (1 << 6)) != 0;

    // SAFETY: `"AuthenticAMD"` vendor and `CPUID.8000_0001H:ECX[2] == 1` verified above,
    // guaranteeing architectural presence of `MSR_VM_CR (0xC001_0114)` at Ring 0.
    let vm_cr = unsafe { msr::read(MSR_VM_CR) };
    let locked_off = (vm_cr & VM_CR_SVMDIS) != 0;

    SvmCaps {
        svm,
        npt,
        nrip_save,
        flush_by_asid,
        locked_off,
    }
}

/// Returns `true` when AMD-V (`SVM` + 4-level `NPT`) is present and not locked off by firmware.
pub(crate) fn is_supported() -> bool {
    let caps = probe_caps();
    caps.svm && caps.npt && !caps.locked_off
}

/// Returns the ABI capability bitmask (`CAP_SVM | CAP_NPT | ...`) for this CPU.
pub(crate) fn caps_bitmask() -> u64 {
    let caps = probe_caps();
    let mut bits = 0u64;
    if caps.svm && !caps.locked_off {
        bits |= CAP_SVM;
        if caps.npt {
            bits |= CAP_NPT | CAP_IRQ_INJECT | CAP_UNRESTRICTED_GUEST | CAP_PCI_IRQ_FORWARD;
        }
    }
    if iommu::status().enabled {
        bits |= CAP_IOMMU;
    }
    bits
}

/// Resolves a mapped kernel virtual address to its physical address by walking `cr3` via HHDM.
fn translate_kernel_va(hhdm: u64, cr3: u64, va: u64) -> Option<u64> {
    let mut table_phys = cr3 & EPT_ADDR_MASK;
    for level in 0..4 {
        let shift = 39 - level * 9;
        let idx = ((va >> shift) & 0x1FF) as usize;
        // SAFETY: `table_phys` is a live kernel 4 KiB page-table frame from active `CR3`,
        // mapped readable in HHDM.
        let entry = unsafe { ((hhdm + table_phys) as *const u64).add(idx).read_volatile() };
        if (entry & 1) == 0 {
            return None;
        }
        if level == 1 && (entry & (1 << 7)) != 0 {
            return Some((entry & 0x000F_FFFF_C000_0000) | (va & 0x3FFF_FFFF));
        }
        if level == 2 && (entry & (1 << 7)) != 0 {
            return Some((entry & 0x000F_FFFF_FFE0_0000) | (va & 0x1F_FFFF));
        }
        if level == 3 {
            return Some((entry & EPT_ADDR_MASK) | (va & 0xFFF));
        }
        table_phys = entry & EPT_ADDR_MASK;
    }
    None
}

fn current_cpu_index() -> usize {
    percpu::current()
        .map_or(0, |cpu| cpu.cpu_id.load(Ordering::Relaxed) as usize)
        .min(percpu::MAX_CPUS - 1)
}

/// Executes one hardware AMD-V (`SVM` + `NPT`) vCPU slice using `hsave_phys` as
/// `MSR_VM_HSAVE_PA`, updating `state` in place and clearing `*ept_dirty` on entry.
pub(crate) fn run_vcpu(
    hhdm: u64,
    hsave_phys: u64,
    vmcb_phys: u64,
    npt_root_phys: u64,
    ept_dirty: &mut bool,
    state: &mut VmVcpuState,
) -> u32 {
    let caps = probe_caps();
    if !caps.svm || !caps.npt || caps.locked_off {
        state.exit_reason = EXIT_ENTRY_FAILED;
        state.vm_instr_error = 0xFFFF;
        return EXIT_ENTRY_FAILED;
    }
    if !hsave_phys.is_multiple_of(PAGE_SIZE)
        || !vmcb_phys.is_multiple_of(PAGE_SIZE)
        || !npt_root_phys.is_multiple_of(PAGE_SIZE)
    {
        state.exit_reason = EXIT_ENTRY_FAILED;
        state.vm_instr_error = 0xFFFD;
        return EXIT_ENTRY_FAILED;
    }

    let _mask = Mask::acquire();
    let cpu_idx = current_cpu_index();

    // SAFETY: Executing at Ring 0 with `IF = 0`; `caps.svm && caps.npt && !caps.locked_off`
    // verified above; `hsave_phys`, `vmcb_phys`, and `npt_root_phys` are owned 4 KiB frames.
    unsafe {
        let cr3 = read_cr3();
        let iopm_va = core::ptr::addr_of!(SVM_IOPM) as u64;
        let msrpm_va = core::ptr::addr_of!(SVM_MSRPM) as u64;
        let host_vmcb_va = HOST_VMCBS[cpu_idx].0.get() as u64;
        let (Some(iopm_phys), Some(msrpm_phys), Some(host_vmcb_phys)) = (
            translate_kernel_va(hhdm, cr3, iopm_va),
            translate_kernel_va(hhdm, cr3, msrpm_va),
            translate_kernel_va(hhdm, cr3, host_vmcb_va),
        ) else {
            state.exit_reason = EXIT_ENTRY_FAILED;
            state.vm_instr_error = 0xFFFE;
            return EXIT_ENTRY_FAILED;
        };

        let orig_efer = msr::read(msr::IA32_EFER);
        if (orig_efer & EFER_SVME) == 0 {
            msr::write(msr::IA32_EFER, orig_efer | EFER_SVME);
        }
        msr::write(MSR_VM_HSAVE_PA, hsave_phys);

        // Save host descriptor tables, SYSCALL/SYSENTER/GS/FS MSRs, and hidden segment caches.
        let saved_gdtr = sgdt();
        let saved_idtr = sidt();
        let saved_star = msr::read(msr::IA32_STAR);
        let saved_lstar = msr::read(msr::IA32_LSTAR);
        let saved_cstar = msr::read(IA32_CSTAR);
        let saved_fmask = msr::read(msr::IA32_FMASK);
        let saved_fs_base = msr::read(msr::IA32_FS_BASE);
        let saved_gs_base = msr::read(msr::IA32_GS_BASE);
        let saved_kernel_gs_base = msr::read(msr::IA32_KERNEL_GS_BASE);
        let saved_sysenter_cs = msr::read(msr::IA32_SYSENTER_CS);
        let saved_sysenter_esp = msr::read(msr::IA32_SYSENTER_ESP);
        let saved_sysenter_eip = msr::read(msr::IA32_SYSENTER_EIP);
        vmsave(host_vmcb_phys);

        let prev_npt = LAST_NPT_ROOT[cpu_idx].swap(npt_root_phys, Ordering::AcqRel);
        let flush_tlb = *ept_dirty || prev_npt != npt_root_phys;

        {
            // Scoped mutable borrow dropped before hardware `VMRUN` reads/writes `vmcb_phys`.
            let vmcb = &mut *((hhdm + vmcb_phys) as *mut [u8; VMCB_SIZE]);
            populate_vmcb_slice(vmcb, npt_root_phys, 1, flush_tlb, state);
            if flush_tlb && caps.flush_by_asid {
                vmcb[VMCB_TLB_CONTROL] = TLB_CTRL_FLUSH_ASID;
            }
            write_vmcb_u64(vmcb, VMCB_IOPM_BASE_PA, iopm_phys);
            write_vmcb_u64(vmcb, VMCB_MSRPM_BASE_PA, msrpm_phys);
        }

        let mut gprs = SvmGuestGprs {
            rbx: state.rbx,
            rcx: state.rcx,
            rdx: state.rdx,
            rsi: state.rsi,
            rdi: state.rdi,
            rbp: state.rbp,
            r8: state.r8,
            r9: state.r9,
            r10: state.r10,
            r11: state.r11,
            r12: state.r12,
            r13: state.r13,
            r14: state.r14,
            r15: state.r15,
        };

        compiler_fence(Ordering::SeqCst);
        run_guest(vmcb_phys, &mut gprs);
        compiler_fence(Ordering::SeqCst);

        // Immediately restore host FS/GS/TR/LDTR hidden segment caches and SYSCALL MSRs.
        vmload(host_vmcb_phys);
        lgdt(&saved_gdtr);
        lidt(&saved_idtr);
        msr::write(msr::IA32_STAR, saved_star);
        msr::write(msr::IA32_LSTAR, saved_lstar);
        msr::write(IA32_CSTAR, saved_cstar);
        msr::write(msr::IA32_FMASK, saved_fmask);
        msr::write(msr::IA32_FS_BASE, saved_fs_base);
        msr::write(msr::IA32_GS_BASE, saved_gs_base);
        msr::write(msr::IA32_KERNEL_GS_BASE, saved_kernel_gs_base);
        msr::write(msr::IA32_SYSENTER_CS, saved_sysenter_cs);
        msr::write(msr::IA32_SYSENTER_ESP, saved_sysenter_esp);
        msr::write(msr::IA32_SYSENTER_EIP, saved_sysenter_eip);
        if (orig_efer & EFER_SVME) == 0 {
            msr::write(msr::IA32_EFER, orig_efer);
        }

        state.rbx = gprs.rbx;
        state.rcx = gprs.rcx;
        state.rdx = gprs.rdx;
        state.rsi = gprs.rsi;
        state.rdi = gprs.rdi;
        state.rbp = gprs.rbp;
        state.r8 = gprs.r8;
        state.r9 = gprs.r9;
        state.r10 = gprs.r10;
        state.r11 = gprs.r11;
        state.r12 = gprs.r12;
        state.r13 = gprs.r13;
        state.r14 = gprs.r14;
        state.r15 = gprs.r15;

        let vmcb = &*((hhdm + vmcb_phys) as *const [u8; VMCB_SIZE]);
        let exit_reason = read_back_vmcb_slice(vmcb, state);
        // On CPUs lacking NRIPS, `read_back_vmcb_slice` already falls back to instruction lengths.
        let _ = caps.nrip_save;
        *ept_dirty = false;
        exit_reason
    }
}
