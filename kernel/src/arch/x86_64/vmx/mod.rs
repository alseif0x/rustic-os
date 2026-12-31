// SPDX-License-Identifier: Apache-2.0
//! Ring-0 Intel VT-x (`VMX` + 4-level EPT) Hypervisor v2 coordinator (`M71`/`M78`).
//!
//! Maintains persistent per-CPU VMX root mode (`VMXON` backed by static `.bss` 4 KiB
//! regions) and persistent per-vCPU VMCS state so steady-state re-entries execute warm
//! `VMRESUME` with `INVEPT`, virtual IRQ injection, Unrestricted Guest (16-bit Real /
//! 32-bit Protected / 64-bit Long Mode), host SYSCALL MSR preservation, and SMP-safe
//! remote `VMCLEAR` on migration and teardown.

pub(crate) mod ept;
pub(crate) mod regs;
mod vmenter;

use alloc::vec::Vec;
use core::{
    fmt::Write as _,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};
use rustic_abi::vm::{
    CAP_IRQ_INJECT, CAP_PCI_IRQ_FORWARD, EPT_RWX, EXIT_CPUID, EXIT_ENTRY_FAILED,
    EXIT_EXTERNAL_INTERRUPT, EXIT_HLT, EXIT_INTERRUPT_WINDOW, EXIT_IO, EXIT_MSR_READ,
    EXIT_MSR_WRITE, EXIT_PREEMPTION_TIMER, EXIT_VMCALL, VCPU_FLAG_IRQ_WINDOW, VCPU_FLAG_RESUMED,
    VCPU_FLAG_SYNC_SREGS, VCPU_FLAG_UNRESTRICTED_GUEST, VmVcpuState,
};
use rustic_kernel::{
    memory::PAGE_SIZE,
    vm::{GuestSyscallMsrs, adjust_vmx_cr, adjust_vmx_ctrl, decode_io_qualification, encode_eptp},
};

use super::{Serial, apic, interrupts::Mask, iommu, memory::Memory, msr, percpu, smp};
use regs::*;
use vmenter::{
    GuestGprs, enter_guest, invept, lgdt, lidt, read_cr0, read_cr3, read_cr4, sgdt, sidt, vmclear,
    vmptrld, vmread, vmwrite, vmxon, write_cr0, write_cr4,
};

const MAX_VMX_CPUS: usize = percpu::MAX_CPUS;
const MAX_ACTIVE_VMCS_PER_CPU: usize = 8;

const CR0_PE: u64 = 1 << 0;
const CR0_NE: u64 = 1 << 5;
const CR0_NW: u64 = 1 << 29;
const CR0_CD: u64 = 1 << 30;
const CR0_PG: u64 = 1 << 31;
const CR0_HOST_OWNED_MASK: u64 = CR0_NE | CR0_NW | CR0_CD;
const CR4_PAE: u64 = 1 << 5;
const CR4_VMXE: u64 = 1 << 13;
const EFER_LME: u64 = 1 << 8;
const EFER_LMA: u64 = 1 << 10;
const RFLAGS_IF: u64 = 1 << 9;
const RFLAGS_RESERVED_MASK: u64 = 0x003F_7FD7;

#[repr(C, align(4096))]
struct AlignedPage([u8; 4096]);

static mut VMXON_PAGES: [AlignedPage; MAX_VMX_CPUS] =
    [const { AlignedPage([0; 4096]) }; MAX_VMX_CPUS];
static VMXON_ACTIVE: [AtomicBool; MAX_VMX_CPUS] = [const { AtomicBool::new(false) }; MAX_VMX_CPUS];
static LOADED_VMCS: [AtomicU64; MAX_VMX_CPUS] = [const { AtomicU64::new(0) }; MAX_VMX_CPUS];
static ACTIVE_VMCS: [[AtomicU64; MAX_ACTIVE_VMCS_PER_CPU]; MAX_VMX_CPUS] =
    [const { [const { AtomicU64::new(0) }; MAX_ACTIVE_VMCS_PER_CPU] }; MAX_VMX_CPUS];

/// Mutable per-VM VT-x execution context tracked across persistent `VMRESUME` slices.
#[derive(Clone, Copy, Debug)]
pub(crate) struct VmxRunState {
    /// Retained for caller compatibility; persistent per-CPU VMXON uses static `.bss` pages.
    #[allow(dead_code)]
    pub vmxon_phys: u64,
    pub vmcs_phys: u64,
    pub ept_root_phys: u64,
    /// `true` once `configure_vmcs_full` has populated this VMCS; preserved across SMP
    /// migrations so `VMCLEAR` + `VMPTRLD` keeps guest `GS_BASE`/`FS_BASE`/`TR`/`LDTR` intact.
    pub initialized: bool,
    pub launched: bool,
    pub cpu: Option<usize>,
    pub ept_dirty: bool,
    pub vmresume_count: u32,
    pub guest_msrs: GuestSyscallMsrs,
}

/// Returns the ABI capability bitmask (`CAP_VMX | CAP_EPT | ...`) for this CPU.
pub(crate) fn caps_bitmask() -> u64 {
    let caps = probe_caps();
    let mut bits = caps.to_abi_bitmask(iommu::status().enabled);
    if (bits & CAP_IRQ_INJECT) != 0 {
        bits |= CAP_PCI_IRQ_FORWARD;
    }
    bits
}

/// Returns `true` when hardware Intel VT-x + 4-level EPT are available on this CPU.
pub(crate) fn is_supported() -> bool {
    let caps = probe_caps();
    caps.vmx && caps.ept
}

fn current_cpu_id() -> usize {
    percpu::current()
        .map(|slot| slot.cpu_id.load(Ordering::Acquire) as usize)
        .unwrap_or(0)
}

/// Translates a mapped kernel virtual address (such as static `.bss` `VMXON_PAGES[cpu]`)
/// into its physical frame address by walking the active 4-level CR3 page tables via HHDM.
unsafe fn translate_active_va(hhdm: u64, va: u64) -> Option<u64> {
    const PRESENT: u64 = 1 << 0;
    const HUGE: u64 = 1 << 7;
    const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

    // SAFETY: Caller runs at Ring 0 with `hhdm` mapping all resident page-table frames.
    let mut table = unsafe { read_cr3() } & ADDR_MASK;
    if table == 0 {
        return None;
    }
    for level in (1..=4).rev() {
        let shift = 12 + (level - 1) * 9;
        let idx = ((va >> shift) & 0x1FF) as usize;
        // SAFETY: `table` is a valid 4 KiB-aligned page-table frame from active CR3.
        let entry = unsafe { ((hhdm + table) as *const u64).add(idx).read_volatile() };
        if (entry & PRESENT) == 0 {
            return None;
        }
        if level == 1 || (entry & HUGE) != 0 {
            if level == 4 {
                return None;
            }
            let mask = (1u64 << shift) - 1;
            return Some((entry & ADDR_MASK & !mask) | (va & mask));
        }
        table = entry & ADDR_MASK;
    }
    None
}

/// Decodes the 64-bit TSS linear base from a 16-byte x86_64 GDT system descriptor at `selector`.
unsafe fn read_tss_base_from_gdt(gdtr_base: u64, tr_selector: u16) -> u64 {
    let off = (tr_selector & !0x7) as u64;
    let ptr = (gdtr_base + off) as *const u64;
    // SAFETY: Caller passes the live kernel GDTR base and active 64-bit TSS selector `0x30`.
    unsafe {
        let low = ptr.read_volatile();
        let high = ptr.add(1).read_volatile();
        let b0 = (low >> 16) & 0x00FF_FFFF;
        let b1 = (low >> 56) & 0xFF;
        let b2 = high & 0xFFFF_FFFF;
        b0 | (b1 << 24) | (b2 << 32)
    }
}

fn write_vmx_revision_id(hhdm: u64, frame_phys: u64, revision_id: u32) {
    debug_assert!(frame_phys.is_multiple_of(PAGE_SIZE));
    // SAFETY: `frame_phys` is a kernel-owned 4 KiB VMXON/VMCS frame mapped RW in HHDM.
    unsafe {
        ((hhdm + frame_phys) as *mut u32).write_volatile(revision_id & 0x7FFF_FFFF);
    }
}

fn record_vmcs_loaded(cpu_id: usize, vmcs_phys: u64) {
    LOADED_VMCS[cpu_id].store(vmcs_phys, Ordering::Release);
    let slots = &ACTIVE_VMCS[cpu_id];
    for slot in slots {
        if slot.load(Ordering::Acquire) == vmcs_phys {
            return;
        }
    }
    for slot in slots {
        if slot
            .compare_exchange(0, vmcs_phys, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return;
        }
    }
}

/// Clears `vmcs_phys` on the calling logical CPU if VMX root mode is active here and
/// `vmcs_phys` is currently loaded or cached as an active VMCS on this CPU.
///
/// Called locally during teardown and remotely from `smp::handle_tlb_shootdown_ipi` (`IF = 0`).
pub(crate) fn clear_if_loaded_on_current_cpu(vmcs_phys: u64) {
    if vmcs_phys == 0 {
        return;
    }
    let cur_cpu = current_cpu_id();
    if cur_cpu >= MAX_VMX_CPUS || !VMXON_ACTIVE[cur_cpu].load(Ordering::Acquire) {
        return;
    }
    let is_loaded = LOADED_VMCS[cur_cpu].load(Ordering::Acquire) == vmcs_phys;
    let mut was_active = false;
    for slot in &ACTIVE_VMCS[cur_cpu] {
        if slot.load(Ordering::Acquire) == vmcs_phys {
            slot.store(0, Ordering::Release);
            was_active = true;
        }
    }
    if is_loaded || was_active {
        // SAFETY: `VMXON_ACTIVE[cur_cpu]` is true, IF=0, and `vmcs_phys` was loaded on this CPU.
        unsafe {
            let _ = vmclear(vmcs_phys);
        }
        if is_loaded {
            LOADED_VMCS[cur_cpu].store(0, Ordering::Release);
        }
    }
}

/// Ensures `vmcs_phys` is `VMCLEAR`'d on whichever CPU (local or remote) last launched
/// or cached it, before its backing 4 KiB physical frame is returned to `Memory`.
pub(crate) fn teardown_vmcs(vmcs_phys: u64, launched_cpu: Option<usize>) {
    if vmcs_phys == 0 {
        return;
    }
    let cur_cpu = current_cpu_id();
    if launched_cpu != Some(cur_cpu) {
        smp::vmclear_remote_cpus(vmcs_phys);
    }
    let _mask = Mask::acquire();
    clear_if_loaded_on_current_cpu(vmcs_phys);
}

/// Enters persistent VMX root operation on `cpu_id` once using its static `.bss` VMXON page.
///
/// Returns `(host_cr0, host_cr4)` satisfying Intel VMX fixed-bit constraints.
unsafe fn ensure_vmxon(hhdm: u64, cpu_id: usize, caps: &VmxCaps) -> Result<(u64, u64), u32> {
    if VMXON_ACTIVE[cpu_id].load(Ordering::Acquire) {
        // SAFETY: Caller runs at Ring 0 with IF=0 in active VMX root mode.
        return Ok(unsafe { (read_cr0(), read_cr4()) });
    }
    // SAFETY: Caller runs at Ring 0 with IF=0 and verified `caps.vmx && caps.ept`.
    unsafe {
        let feat = msr::read(IA32_FEATURE_CONTROL);
        if (feat & FEATURE_CONTROL_LOCK) == 0 {
            msr::write(
                IA32_FEATURE_CONTROL,
                feat | FEATURE_CONTROL_LOCK | FEATURE_CONTROL_VMXON_OUTSIDE_SMX,
            );
        } else if (feat & FEATURE_CONTROL_VMXON_OUTSIDE_SMX) == 0 {
            return Err(0xFFFE);
        }

        let saved_cr0 = read_cr0();
        let saved_cr4 = read_cr4();
        let cr0_fixed0 = msr::read(IA32_VMX_CR0_FIXED0);
        let cr0_fixed1 = msr::read(IA32_VMX_CR0_FIXED1);
        let cr4_fixed0 = msr::read(IA32_VMX_CR4_FIXED0);
        let cr4_fixed1 = msr::read(IA32_VMX_CR4_FIXED1);

        let vmx_cr0 = adjust_vmx_cr(saved_cr0, cr0_fixed0, cr0_fixed1);
        let vmx_cr4 = adjust_vmx_cr(saved_cr4 | CR4_VMXE, cr4_fixed0, cr4_fixed1);

        let vmxon_va = core::ptr::addr_of!(VMXON_PAGES)
            .cast::<AlignedPage>()
            .add(cpu_id) as u64;
        let Some(vmxon_phys) =
            translate_active_va(hhdm, vmxon_va).filter(|p| p.is_multiple_of(PAGE_SIZE))
        else {
            return Err(0xFFFB);
        };

        ((hhdm + vmxon_phys) as *mut u8).write_bytes(0, PAGE_SIZE as usize);
        write_vmx_revision_id(hhdm, vmxon_phys, caps.revision_id);

        write_cr0(vmx_cr0);
        write_cr4(vmx_cr4);
        if !vmxon(vmxon_phys) {
            write_cr4(saved_cr4);
            write_cr0(saved_cr0);
            return Err(0xFFFD);
        }
        VMXON_ACTIVE[cpu_id].store(true, Ordering::Release);
        Ok((vmx_cr0, vmx_cr4))
    }
}

const IA32_TSC_AUX: u32 = 0xC000_0103;

const fn is_canonical_addr(addr: u64) -> bool {
    let sign = (addr as i64) >> 47;
    sign == 0 || sign == -1
}

struct SavedHostSyscallMsrs {
    star: u64,
    lstar: u64,
    cstar: u64,
    fmask: u64,
    kernel_gs_base: u64,
}

impl SavedHostSyscallMsrs {
    unsafe fn save() -> Self {
        // SAFETY: Ring-0 x86_64 long mode; SYSCALL & KERNEL_GS_BASE MSRs are architectural.
        unsafe {
            Self {
                star: msr::read(msr::IA32_STAR),
                lstar: msr::read(msr::IA32_LSTAR),
                cstar: msr::read(IA32_CSTAR),
                fmask: msr::read(msr::IA32_FMASK),
                kernel_gs_base: msr::read(msr::IA32_KERNEL_GS_BASE),
            }
        }
    }

    unsafe fn load_guest(guest: &GuestSyscallMsrs) {
        // SAFETY: Guest canonical addresses are pre-validated before entering `guest`;
        // Ring-0 IF=0 holds exclusive CPU ownership until `restore()`.
        unsafe {
            msr::write(msr::IA32_STAR, guest.star);
            if is_canonical_addr(guest.lstar) {
                msr::write(msr::IA32_LSTAR, guest.lstar);
            }
            if is_canonical_addr(guest.cstar) {
                msr::write(IA32_CSTAR, guest.cstar);
            }
            msr::write(msr::IA32_FMASK, guest.fmask);
            if is_canonical_addr(guest.kernel_gs_base) {
                msr::write(msr::IA32_KERNEL_GS_BASE, guest.kernel_gs_base);
            }
        }
    }

    unsafe fn capture_guest(guest: &mut GuestSyscallMsrs) {
        // SAFETY: Captures any guest `SWAPGS` updates to `IA32_KERNEL_GS_BASE` before host restore.
        unsafe {
            guest.kernel_gs_base = msr::read(msr::IA32_KERNEL_GS_BASE);
        }
    }

    unsafe fn restore(&self) {
        // SAFETY: Restores the exact canonical host MSR values captured prior to VM-Entry.
        unsafe {
            msr::write(msr::IA32_STAR, self.star);
            msr::write(msr::IA32_LSTAR, self.lstar);
            msr::write(IA32_CSTAR, self.cstar);
            msr::write(msr::IA32_FMASK, self.fmask);
            msr::write(msr::IA32_KERNEL_GS_BASE, self.kernel_gs_base);
        }
    }
}

/// Services architectural CPU-context MSR reads/writes (`FS_BASE`, `GS_BASE`, `KERNEL_GS_BASE`,
/// `STAR`/`LSTAR`/`CSTAR`/`FMASK`, `TSC_AUX`, `SYSENTER_*`) directly against the active VMCS
/// and `ctx.guest_msrs` so Linux per-CPU `%gs` and `SYSCALL` setup execute accurately.
unsafe fn try_service_guest_context_msr(
    ctx: &mut VmxRunState,
    state: &mut VmVcpuState,
    is_write: bool,
) -> bool {
    let msr_id = state.rcx as u32;
    let val = (state.rdx << 32) | (state.rax & 0xFFFF_FFFF);
    // SAFETY: Caller has the active VMCS loaded at Ring 0 with IF=0.
    unsafe {
        if is_write {
            match msr_id {
                msr::IA32_FS_BASE if is_canonical_addr(val) => {
                    let _ = vmwrite(GUEST_FS_BASE, val);
                }
                msr::IA32_GS_BASE if is_canonical_addr(val) => {
                    let _ = vmwrite(GUEST_GS_BASE, val);
                }
                msr::IA32_KERNEL_GS_BASE if is_canonical_addr(val) => {
                    ctx.guest_msrs.kernel_gs_base = val;
                }
                msr::IA32_STAR => ctx.guest_msrs.star = val,
                msr::IA32_LSTAR if is_canonical_addr(val) => ctx.guest_msrs.lstar = val,
                IA32_CSTAR if is_canonical_addr(val) => ctx.guest_msrs.cstar = val,
                msr::IA32_FMASK => ctx.guest_msrs.fmask = val,
                IA32_TSC_AUX => ctx.guest_msrs.tsc_aux = val,
                msr::IA32_SYSENTER_CS => {
                    let _ = vmwrite(GUEST_SYSENTER_CS, val & 0xFFFF);
                }
                msr::IA32_SYSENTER_ESP if is_canonical_addr(val) => {
                    let _ = vmwrite(GUEST_SYSENTER_ESP, val);
                }
                msr::IA32_SYSENTER_EIP if is_canonical_addr(val) => {
                    let _ = vmwrite(GUEST_SYSENTER_EIP, val);
                }
                _ => return false,
            }
        } else {
            let out = match msr_id {
                msr::IA32_FS_BASE => vmread(GUEST_FS_BASE),
                msr::IA32_GS_BASE => vmread(GUEST_GS_BASE),
                msr::IA32_KERNEL_GS_BASE => ctx.guest_msrs.kernel_gs_base,
                msr::IA32_STAR => ctx.guest_msrs.star,
                msr::IA32_LSTAR => ctx.guest_msrs.lstar,
                IA32_CSTAR => ctx.guest_msrs.cstar,
                msr::IA32_FMASK => ctx.guest_msrs.fmask,
                IA32_TSC_AUX => ctx.guest_msrs.tsc_aux,
                msr::IA32_SYSENTER_CS => vmread(GUEST_SYSENTER_CS),
                msr::IA32_SYSENTER_ESP => vmread(GUEST_SYSENTER_ESP),
                msr::IA32_SYSENTER_EIP => vmread(GUEST_SYSENTER_EIP),
                _ => return false,
            };
            state.rax = out & 0xFFFF_FFFF;
            state.rdx = out >> 32;
        }
    }
    let ilen = if state.exit_instr_len != 0 {
        u64::from(state.exit_instr_len)
    } else {
        2
    };
    state.rip = state.rip.wrapping_add(ilen);
    true
}

/// Executes one hardware VT-x vCPU slice using persistent `VMRESUME` state in `ctx`,
/// updating both `ctx` and `state` in place with post-exit architectural state.
pub(crate) fn run_vcpu_state(hhdm: u64, ctx: &mut VmxRunState, state: &mut VmVcpuState) -> u32 {
    let caps = probe_caps();
    if !caps.vmx || !caps.ept {
        state.exit_reason = EXIT_ENTRY_FAILED;
        state.vm_instr_error = 0xFFFF;
        return EXIT_ENTRY_FAILED;
    }

    let want_ug = (state.flags & VCPU_FLAG_UNRESTRICTED_GUEST) != 0;
    if want_ug && !caps.unrestricted_guest && (state.cr0 & (CR0_PE | CR0_PG)) != (CR0_PE | CR0_PG) {
        state.exit_reason = EXIT_ENTRY_FAILED;
        state.vm_instr_error = 0xFFFA;
        return EXIT_ENTRY_FAILED;
    }
    let use_ug = want_ug && caps.unrestricted_guest;

    // Clear a migrated VMCS on remote CPUs BEFORE masking interrupts (`IF = 1`) so
    // `smp::vmclear_remote_cpus` can never deadlock against a peer CPU's TLB shootdown IPI.
    let (_mask, cur_cpu) = loop {
        let pre_cpu = current_cpu_id();
        if pre_cpu >= MAX_VMX_CPUS {
            state.exit_reason = EXIT_ENTRY_FAILED;
            state.vm_instr_error = 0xFFFA;
            return EXIT_ENTRY_FAILED;
        }
        if ctx.cpu.is_some_and(|prev| prev != pre_cpu) {
            smp::vmclear_remote_cpus(ctx.vmcs_phys);
            ctx.launched = false;
            ctx.cpu = None;
        }

        let mask = Mask::acquire();
        let cur_cpu = current_cpu_id();
        if cur_cpu >= MAX_VMX_CPUS {
            state.exit_reason = EXIT_ENTRY_FAILED;
            state.vm_instr_error = 0xFFFA;
            return EXIT_ENTRY_FAILED;
        }
        if ctx.cpu.is_some_and(|prev| prev != cur_cpu) {
            drop(mask);
            continue;
        }
        break (mask, cur_cpu);
    };

    // SAFETY: Running at Ring 0 with IF=0, verified `caps.vmx && caps.ept`, and owned 4 KiB
    // `vmcs_phys` and `ept_root_phys` physical frames.
    unsafe {
        let (host_cr0, host_cr4) = match ensure_vmxon(hhdm, cur_cpu, &caps) {
            Ok(crs) => crs,
            Err(code) => {
                state.exit_reason = EXIT_ENTRY_FAILED;
                state.vm_instr_error = code;
                return EXIT_ENTRY_FAILED;
            }
        };

        let saved_gdtr = sgdt();
        let saved_idtr = sidt();
        let saved_msrs = SavedHostSyscallMsrs::save();

        let cr0_fixed0 = msr::read(IA32_VMX_CR0_FIXED0);
        let cr0_fixed1 = msr::read(IA32_VMX_CR0_FIXED1);
        let cr4_fixed0 = msr::read(IA32_VMX_CR4_FIXED0);
        let cr4_fixed1 = msr::read(IA32_VMX_CR4_FIXED1);
        let eptp = encode_eptp(ctx.ept_root_phys, caps.ept_wb);

        let resume = if !ctx.initialized {
            write_vmx_revision_id(hhdm, ctx.vmcs_phys, caps.revision_id);
            if !vmclear(ctx.vmcs_phys) || !vmptrld(ctx.vmcs_phys) {
                state.exit_reason = EXIT_ENTRY_FAILED;
                state.vm_instr_error = 0xFFFC;
                return EXIT_ENTRY_FAILED;
            }
            record_vmcs_loaded(cur_cpu, ctx.vmcs_phys);
            ctx.cpu = Some(cur_cpu);
            configure_vmcs_full(
                &caps,
                &saved_gdtr,
                &saved_idtr,
                host_cr0,
                host_cr4,
                eptp,
                state,
                use_ug,
                cr0_fixed0,
                cr0_fixed1,
                cr4_fixed0,
                cr4_fixed1,
            );
            ctx.initialized = true;
            false
        } else if !ctx.launched || ctx.cpu != Some(cur_cpu) {
            // Intel SDM Vol 3C §31.3: remote `VMCLEAR` already flushed all guest VMCS fields
            // (`GS_BASE`, `FS_BASE`, `TR`, `LDTR`, `ES/FS/GS`, `SYSENTER_*`) to `ctx.vmcs_phys`.
            // Reload via `VMPTRLD`, refresh per-CPU host + dynamic state, flush EPT, and `VMLAUNCH`.
            if !vmptrld(ctx.vmcs_phys) {
                state.exit_reason = EXIT_ENTRY_FAILED;
                state.vm_instr_error = 0xFFFC;
                return EXIT_ENTRY_FAILED;
            }
            record_vmcs_loaded(cur_cpu, ctx.vmcs_phys);
            ctx.cpu = Some(cur_cpu);
            update_vmcs_dynamic(
                &caps,
                &saved_gdtr,
                &saved_idtr,
                host_cr0,
                host_cr4,
                eptp,
                state,
                use_ug,
                cr0_fixed0,
                cr0_fixed1,
                cr4_fixed0,
                cr4_fixed1,
            );
            ctx.ept_dirty = true;
            false
        } else {
            if LOADED_VMCS[cur_cpu].load(Ordering::Acquire) != ctx.vmcs_phys {
                if !vmptrld(ctx.vmcs_phys) {
                    state.exit_reason = EXIT_ENTRY_FAILED;
                    state.vm_instr_error = 0xFFFC;
                    return EXIT_ENTRY_FAILED;
                }
                record_vmcs_loaded(cur_cpu, ctx.vmcs_phys);
            }
            update_vmcs_dynamic(
                &caps,
                &saved_gdtr,
                &saved_idtr,
                host_cr0,
                host_cr4,
                eptp,
                state,
                use_ug,
                cr0_fixed0,
                cr0_fixed1,
                cr4_fixed0,
                cr4_fixed1,
            );
            true
        };

        if ctx.ept_dirty {
            if caps.invept_single {
                let _ = invept(INVEPT_TYPE_SINGLE_CONTEXT, eptp);
            } else if caps.invept_all {
                let _ = invept(INVEPT_TYPE_ALL_CONTEXT, 0);
            }
            ctx.ept_dirty = false;
        }

        let guest_rflags = (state.rflags | 0x2) & RFLAGS_RESERVED_MASK;
        let injected = apply_irq_injection(&caps, state, guest_rflags);

        let mut gprs = GuestGprs {
            rax: state.rax,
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

        SavedHostSyscallMsrs::load_guest(&ctx.guest_msrs);
        let entered = enter_guest(&mut gprs, resume);

        // Always capture guest SWAPGS updates and restore exact kernel GDTR/IDTR/SYSCALL MSRs.
        SavedHostSyscallMsrs::capture_guest(&mut ctx.guest_msrs);
        lgdt(&saved_gdtr);
        lidt(&saved_idtr);
        saved_msrs.restore();

        if !entered {
            state.flags &= !(VCPU_FLAG_RESUMED | VCPU_FLAG_IRQ_WINDOW);
            state.vmresume_count = ctx.vmresume_count;
            state.exit_reason = EXIT_ENTRY_FAILED;
            state.vm_instr_error = vmread(VM_INSTRUCTION_ERROR) as u32;
            return EXIT_ENTRY_FAILED;
        }

        let raw_exit_reason = vmread(VM_EXIT_REASON);
        let entry_failure = (raw_exit_reason & (1u64 << 31)) != 0;
        let basic_reason = (raw_exit_reason & 0xFFFF) as u32;

        state.flags &= !(VCPU_FLAG_SYNC_SREGS | VCPU_FLAG_IRQ_WINDOW | VCPU_FLAG_RESUMED);
        if !entry_failure {
            if resume {
                ctx.vmresume_count = ctx.vmresume_count.saturating_add(1);
                state.flags |= VCPU_FLAG_RESUMED;
            } else {
                ctx.launched = true;
                ctx.cpu = Some(cur_cpu);
            }
            if injected {
                state.inject_irq_pending = 0;
            }
        }
        if basic_reason == EXIT_INTERRUPT_WINDOW {
            state.flags |= VCPU_FLAG_IRQ_WINDOW;
        }

        state.rax = gprs.rax;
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

        read_back_guest_vmcs(state);

        let qual = vmread(EXIT_QUALIFICATION);
        let instr_len = vmread(VM_EXIT_INSTRUCTION_LEN) as u32;
        let gpa = vmread(GUEST_PHYSICAL_ADDRESS);

        state.vmresume_count = ctx.vmresume_count;
        state.exit_reason = basic_reason;
        state.exit_qualification = qual;
        state.exit_instr_len = instr_len;
        state.guest_phys_addr = gpa;
        state.vm_instr_error = 0;

        if basic_reason == EXIT_IO {
            let (port, size, is_in) = decode_io_qualification(qual);
            state.io_port = port;
            state.io_size = size;
            state.io_is_in = u8::from(is_in);
            state.io_data = if is_in { 0 } else { state.rax as u32 };
        } else {
            state.io_port = 0;
            state.io_size = 0;
            state.io_is_in = 0;
            state.io_data = 0;
        }
        if basic_reason == EXIT_CPUID {
            match state.rax as u32 {
                0x0000_0001 => {
                    // Expose safe host CPUID.1:ECX hardware RNG/crypto pass-through bits
                    // (`RDRAND` bit 30, `AES-NI` bit 25, `PCLMULQDQ` bit 1) via `guest_phys_addr`
                    // so Linux inside Driver-Domain VMs initializes hardware CRNG & AES-NI cleanly
                    // without ever advertising instructions absent on the physical CPU.
                    const SAFE_CPUID1_ECX_PASSTHROUGH: u32 = (1 << 30) | (1 << 25) | (1 << 1);
                    state.guest_phys_addr =
                        u64::from(cpuid_leaf1_ecx() & SAFE_CPUID1_ECX_PASSTHROUGH);
                }
                0x0000_0015 | 0x0000_0016 => {
                    // Expose calibrated host TSC frequency (kHz) via `guest_phys_addr` (unused on
                    // `EXIT_CPUID`) so Ring-3 CPUID leaf `0x15`/`0x16` gives Linux exact TSC calibration.
                    state.guest_phys_addr = apic::tsc_khz();
                }
                _ => {}
            }
        }
        if basic_reason == EXIT_MSR_WRITE && (state.rcx as u32) == 0x0000_06E0 {
            // Translate guest hardware-TSC `IA32_TSC_DEADLINE` into kernel monotonic nanoseconds
            // and deliver it via `guest_phys_addr` (unused on `EXIT_MSR_WRITE`) WITHOUT clobbering
            // architectural guest `RAX`/`RDX` registers.
            let guest_deadline = (state.rdx << 32) | (state.rax & 0xFFFF_FFFF);
            let translated_ns = if guest_deadline == 0 {
                0
            } else {
                let now_tsc = apic::read_tsc();
                let now_ns = apic::monotonic_ns().max(1);
                if guest_deadline <= now_tsc {
                    now_ns
                } else {
                    let delta_tsc = guest_deadline - now_tsc;
                    let hz = apic::tsc_hz();
                    let delta_ns = if hz > 0 {
                        let ns =
                            (u128::from(delta_tsc).saturating_mul(1_000_000_000)) / u128::from(hz);
                        u64::try_from(ns).unwrap_or(u64::MAX)
                    } else {
                        delta_tsc
                    };
                    now_ns.saturating_add(delta_ns).max(1)
                }
            };
            state.guest_phys_addr = translated_ns;
        }
        if (basic_reason == EXIT_MSR_READ || basic_reason == EXIT_MSR_WRITE)
            && try_service_guest_context_msr(ctx, state, basic_reason == EXIT_MSR_WRITE)
        {
            state.exit_reason = EXIT_PREEMPTION_TIMER;
            return EXIT_PREEMPTION_TIMER;
        }
        basic_reason
    }
}

unsafe fn read_back_guest_vmcs(state: &mut VmVcpuState) {
    // SAFETY: Caller has an active VMCS loaded via `vmptrld` at Ring 0 with IF=0.
    unsafe {
        state.rip = vmread(GUEST_RIP);
        state.rsp = vmread(GUEST_RSP);
        state.rflags = vmread(GUEST_RFLAGS);
        state.cr0 = (vmread(GUEST_CR0) & !CR0_HOST_OWNED_MASK)
            | (vmread(CR0_READ_SHADOW) & CR0_HOST_OWNED_MASK);
        state.cr3 = vmread(GUEST_CR3);
        state.cr4 = (vmread(GUEST_CR4) & !CR4_VMXE) | (vmread(CR4_READ_SHADOW) & CR4_VMXE);
        state.efer = vmread(GUEST_IA32_EFER);

        state.gdtr_base = vmread(GUEST_GDTR_BASE);
        state.gdtr_limit = vmread(GUEST_GDTR_LIMIT) as u16;
        state.idtr_base = vmread(GUEST_IDTR_BASE);
        state.idtr_limit = vmread(GUEST_IDTR_LIMIT) as u16;

        state.cs_selector = vmread(GUEST_CS_SELECTOR) as u16;
        state.cs_base = vmread(GUEST_CS_BASE);
        state.cs_limit = vmread(GUEST_CS_LIMIT) as u32;
        state.cs_ar = vmread(GUEST_CS_AR_BYTES) as u32;

        state.ds_selector = vmread(GUEST_DS_SELECTOR) as u16;
        state.ds_base = vmread(GUEST_DS_BASE);
        state.ds_limit = vmread(GUEST_DS_LIMIT) as u32;
        state.ds_ar = vmread(GUEST_DS_AR_BYTES) as u32;

        state.ss_selector = vmread(GUEST_SS_SELECTOR) as u16;
        state.ss_base = vmread(GUEST_SS_BASE);
    }
}

unsafe fn apply_irq_injection(caps: &VmxCaps, state: &VmVcpuState, guest_rflags: u64) -> bool {
    let proc_msr = if caps.true_ctls {
        IA32_VMX_TRUE_PROCBASED_CTLS
    } else {
        IA32_VMX_PROCBASED_CTLS
    };
    let mut proc_desired =
        CPU_BASED_HLT_EXITING | CPU_BASED_UNCOND_IO_EXITING | CPU_BASED_ACTIVATE_SECONDARY;

    // SAFETY: Caller has an active VMCS loaded via `vmptrld` at Ring 0 with IF=0.
    unsafe {
        let mut injected = false;
        if state.inject_irq_pending != 0 {
            let intr_info = vmread(GUEST_INTERRUPTIBILITY_INFO);
            if (guest_rflags & RFLAGS_IF) != 0 && (intr_info & 0x3) == 0 {
                // External interrupt (type 0), valid (bit 31), no error code.
                let info = (1u64 << 31) | u64::from(state.inject_irq_vector);
                let _ = vmwrite(VM_ENTRY_INTR_INFO_FIELD, info);
                injected = true;
            } else {
                let _ = vmwrite(VM_ENTRY_INTR_INFO_FIELD, 0);
                proc_desired |= CPU_BASED_INTR_WINDOW_EXITING;
            }
        } else {
            let _ = vmwrite(VM_ENTRY_INTR_INFO_FIELD, 0);
            if (state.flags & VCPU_FLAG_IRQ_WINDOW) != 0 {
                proc_desired |= CPU_BASED_INTR_WINDOW_EXITING;
            }
        }
        let proc_ctls = adjust_vmx_ctrl(proc_desired, msr::read(proc_msr));
        let _ = vmwrite(CPU_BASED_VM_EXEC_CONTROL, u64::from(proc_ctls));
        injected
    }
}

unsafe fn write_host_dynamic(
    gdtr: &vmenter::DescriptorTableReg,
    idtr: &vmenter::DescriptorTableReg,
    host_cr0: u64,
    host_cr4: u64,
) {
    // SAFETY: Caller has active VMCS at Ring 0 with IF=0.
    unsafe {
        let host_cr3 = read_cr3();
        let tr_base = read_tss_base_from_gdt(gdtr.base, 0x30);
        let _ = vmwrite(HOST_CR0, host_cr0);
        let _ = vmwrite(HOST_CR3, host_cr3);
        let _ = vmwrite(HOST_CR4, host_cr4);
        let _ = vmwrite(HOST_FS_BASE, msr::read(msr::IA32_FS_BASE));
        let _ = vmwrite(HOST_GS_BASE, msr::read(msr::IA32_GS_BASE));
        let _ = vmwrite(HOST_TR_BASE, tr_base);
        let _ = vmwrite(HOST_GDTR_BASE, gdtr.base);
        let _ = vmwrite(HOST_IDTR_BASE, idtr.base);
        let _ = vmwrite(HOST_IA32_EFER, msr::read(msr::IA32_EFER));
    }
}

unsafe fn write_guest_segments(state: &VmVcpuState, use_ug: bool, sync_es_fs_gs: bool) {
    let legacy_defaults = !use_ug && state.cs_ar == 0;
    let (cs_sel, cs_base, cs_lim, cs_ar) = if legacy_defaults {
        (0x08u64, 0u64, 0xFFFF_FFFFu64, 0xA09Bu64)
    } else {
        (
            u64::from(state.cs_selector),
            state.cs_base,
            u64::from(state.cs_limit),
            u64::from(state.cs_ar),
        )
    };
    let (ds_sel, ds_base, ds_lim, ds_ar) = if legacy_defaults {
        (0x10u64, 0u64, 0xFFFF_FFFFu64, 0xC093u64)
    } else {
        (
            u64::from(state.ds_selector),
            state.ds_base,
            u64::from(state.ds_limit),
            u64::from(state.ds_ar),
        )
    };
    let (ss_sel, ss_base) = if legacy_defaults {
        (0x10u64, 0u64)
    } else {
        (u64::from(state.ss_selector), state.ss_base)
    };
    let gdtr_lim = if legacy_defaults && state.gdtr_limit == 0 {
        0x1Fu64
    } else {
        u64::from(state.gdtr_limit)
    };

    // SAFETY: Caller has active VMCS at Ring 0 with IF=0.
    unsafe {
        let _ = vmwrite(GUEST_CS_SELECTOR, cs_sel);
        let _ = vmwrite(GUEST_CS_BASE, cs_base);
        let _ = vmwrite(GUEST_CS_LIMIT, cs_lim);
        let _ = vmwrite(GUEST_CS_AR_BYTES, cs_ar);

        let _ = vmwrite(GUEST_SS_SELECTOR, ss_sel);
        let _ = vmwrite(GUEST_SS_BASE, ss_base);
        let _ = vmwrite(GUEST_SS_LIMIT, ds_lim);
        let _ = vmwrite(GUEST_SS_AR_BYTES, ds_ar);

        let _ = vmwrite(GUEST_DS_SELECTOR, ds_sel);
        let _ = vmwrite(GUEST_DS_BASE, ds_base);
        let _ = vmwrite(GUEST_DS_LIMIT, ds_lim);
        let _ = vmwrite(GUEST_DS_AR_BYTES, ds_ar);

        if sync_es_fs_gs {
            for (sel_f, base_f, lim_f, ar_f) in [
                (
                    GUEST_ES_SELECTOR,
                    GUEST_ES_BASE,
                    GUEST_ES_LIMIT,
                    GUEST_ES_AR_BYTES,
                ),
                (
                    GUEST_FS_SELECTOR,
                    GUEST_FS_BASE,
                    GUEST_FS_LIMIT,
                    GUEST_FS_AR_BYTES,
                ),
                (
                    GUEST_GS_SELECTOR,
                    GUEST_GS_BASE,
                    GUEST_GS_LIMIT,
                    GUEST_GS_AR_BYTES,
                ),
            ] {
                let _ = vmwrite(sel_f, ds_sel);
                let _ = vmwrite(base_f, ds_base);
                let _ = vmwrite(lim_f, ds_lim);
                let _ = vmwrite(ar_f, ds_ar);
            }
        }

        let _ = vmwrite(GUEST_GDTR_BASE, state.gdtr_base);
        let _ = vmwrite(GUEST_GDTR_LIMIT, gdtr_lim);
        let _ = vmwrite(GUEST_IDTR_BASE, state.idtr_base);
        let _ = vmwrite(GUEST_IDTR_LIMIT, u64::from(state.idtr_limit));
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn write_guest_core_and_mode_controls(
    caps: &VmxCaps,
    state: &VmVcpuState,
    use_ug: bool,
    cr0_fixed0: u64,
    cr0_fixed1: u64,
    cr4_fixed0: u64,
    cr4_fixed1: u64,
) -> bool {
    let entry_msr = if caps.true_ctls {
        IA32_VMX_TRUE_ENTRY_CTLS
    } else {
        IA32_VMX_ENTRY_CTLS
    };
    let ia32e_guest = if use_ug {
        (state.efer & EFER_LMA) != 0
    } else {
        true
    };

    // SAFETY: Caller has active VMCS at Ring 0 with IF=0.
    unsafe {
        let prev_sec = vmread(SECONDARY_VM_EXEC_CONTROL);
        let prev_entry = vmread(VM_ENTRY_CONTROLS);

        let mut sec_desired = SECONDARY_EXEC_ENABLE_EPT | SECONDARY_EXEC_RDTSCP;
        if use_ug {
            sec_desired |= SECONDARY_EXEC_UNRESTRICTED_GUEST;
        }
        let sec_ctls = adjust_vmx_ctrl(sec_desired, msr::read(IA32_VMX_PROCBASED_CTLS2));

        let mut entry_desired = VM_ENTRY_LOAD_IA32_EFER;
        if ia32e_guest {
            entry_desired |= VM_ENTRY_IA32E_GUEST;
        }
        let entry_ctls = adjust_vmx_ctrl(entry_desired, msr::read(entry_msr));

        let _ = vmwrite(SECONDARY_VM_EXEC_CONTROL, u64::from(sec_ctls));
        let _ = vmwrite(VM_ENTRY_CONTROLS, u64::from(entry_ctls));

        let guest_cr0 = if use_ug {
            // Intel SDM 26.3.1.1: CR0.PE and CR0.PG need not be 1 under Unrestricted Guest.
            let ug_fixed0 = cr0_fixed0 & !(CR0_PE | CR0_PG);
            adjust_vmx_cr(state.cr0, ug_fixed0, cr0_fixed1)
        } else {
            adjust_vmx_cr(state.cr0 | CR0_PG | CR0_NE | CR0_PE, cr0_fixed0, cr0_fixed1)
        };
        let guest_cr4 = if ia32e_guest {
            adjust_vmx_cr(state.cr4 | CR4_PAE | CR4_VMXE, cr4_fixed0, cr4_fixed1)
        } else {
            adjust_vmx_cr(state.cr4, cr4_fixed0, cr4_fixed1)
        };
        let guest_efer = if use_ug {
            state.efer
        } else {
            state.efer | EFER_LME | EFER_LMA
        };
        let guest_rflags = (state.rflags | 0x2) & RFLAGS_RESERVED_MASK;

        let _ = vmwrite(GUEST_CR0, guest_cr0);
        let _ = vmwrite(CR0_READ_SHADOW, state.cr0);
        let _ = vmwrite(GUEST_CR3, state.cr3);
        let _ = vmwrite(GUEST_CR4, guest_cr4);
        let _ = vmwrite(CR4_READ_SHADOW, state.cr4 & !CR4_VMXE);
        let _ = vmwrite(GUEST_IA32_EFER, guest_efer);
        let _ = vmwrite(GUEST_RIP, state.rip);
        let _ = vmwrite(GUEST_RSP, state.rsp);
        let _ = vmwrite(GUEST_RFLAGS, guest_rflags);

        let prev_ug = (prev_sec & u64::from(SECONDARY_EXEC_UNRESTRICTED_GUEST)) != 0;
        let prev_ia32e = (prev_entry & u64::from(VM_ENTRY_IA32E_GUEST)) != 0;
        prev_ug != use_ug || prev_ia32e != ia32e_guest
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn configure_vmcs_full(
    caps: &VmxCaps,
    gdtr: &vmenter::DescriptorTableReg,
    idtr: &vmenter::DescriptorTableReg,
    host_cr0: u64,
    host_cr4: u64,
    eptp: u64,
    state: &VmVcpuState,
    use_ug: bool,
    cr0_fixed0: u64,
    cr0_fixed1: u64,
    cr4_fixed0: u64,
    cr4_fixed1: u64,
) {
    // SAFETY: Caller has active VMCS via `vmptrld` at Ring 0 with IF=0.
    unsafe {
        let (pin_msr, exit_msr) = if caps.true_ctls {
            (IA32_VMX_TRUE_PINBASED_CTLS, IA32_VMX_TRUE_EXIT_CTLS)
        } else {
            (IA32_VMX_PINBASED_CTLS, IA32_VMX_EXIT_CTLS)
        };

        let pin_ctls = adjust_vmx_ctrl(PIN_BASED_EXT_INTR_EXITING, msr::read(pin_msr));
        let exit_ctls = adjust_vmx_ctrl(
            VM_EXIT_HOST_ADDR_SPACE_SIZE | VM_EXIT_SAVE_IA32_EFER | VM_EXIT_LOAD_IA32_EFER,
            msr::read(exit_msr),
        );

        let _ = vmwrite(PIN_BASED_VM_EXEC_CONTROL, u64::from(pin_ctls));
        let _ = vmwrite(VM_EXIT_CONTROLS, u64::from(exit_ctls));
        let _ = vmwrite(VM_ENTRY_INTR_INFO_FIELD, 0);
        let _ = vmwrite(VM_ENTRY_EXCEPTION_ERR_CODE, 0);
        let _ = vmwrite(VM_ENTRY_INSTRUCTION_LEN, 0);
        let _ = vmwrite(EXCEPTION_BITMAP, 0);
        let _ = vmwrite(EPT_POINTER, eptp);
        let _ = vmwrite(CR0_GUEST_HOST_MASK, CR0_HOST_OWNED_MASK);
        let _ = vmwrite(CR4_GUEST_HOST_MASK, CR4_VMXE);
        let _ = vmwrite(CR0_READ_SHADOW, state.cr0);
        let _ = vmwrite(CR4_READ_SHADOW, state.cr4 & !CR4_VMXE);

        // Host-State Area (static selectors + live per-CPU bases/CRs)
        let _ = vmwrite(HOST_CS_SELECTOR, 0x08);
        let _ = vmwrite(HOST_SS_SELECTOR, 0x10);
        let _ = vmwrite(HOST_DS_SELECTOR, 0x10);
        let _ = vmwrite(HOST_ES_SELECTOR, 0x10);
        let _ = vmwrite(HOST_FS_SELECTOR, 0x00);
        let _ = vmwrite(HOST_GS_SELECTOR, 0x00);
        let _ = vmwrite(HOST_TR_SELECTOR, 0x30);
        let _ = vmwrite(HOST_IA32_SYSENTER_CS, msr::read(msr::IA32_SYSENTER_CS));
        let _ = vmwrite(HOST_IA32_SYSENTER_ESP, msr::read(msr::IA32_SYSENTER_ESP));
        let _ = vmwrite(HOST_IA32_SYSENTER_EIP, msr::read(msr::IA32_SYSENTER_EIP));
        write_host_dynamic(gdtr, idtr, host_cr0, host_cr4);

        // Guest core registers + execution mode controls + all segment/descriptor registers
        let _ = write_guest_core_and_mode_controls(
            caps, state, use_ug, cr0_fixed0, cr0_fixed1, cr4_fixed0, cr4_fixed1,
        );
        write_guest_segments(state, use_ug, true);

        // Busy 64/32-bit TSS (`TR`, type 0xB valid in Real, Protected, and Long Mode) & unusable `LDTR`.
        let _ = vmwrite(GUEST_TR_SELECTOR, 0x18);
        let _ = vmwrite(GUEST_TR_BASE, 0);
        let _ = vmwrite(GUEST_TR_LIMIT, 0x67);
        let _ = vmwrite(GUEST_TR_AR_BYTES, 0x008B);

        let _ = vmwrite(GUEST_LDTR_SELECTOR, 0);
        let _ = vmwrite(GUEST_LDTR_BASE, 0);
        let _ = vmwrite(GUEST_LDTR_LIMIT, 0);
        let _ = vmwrite(GUEST_LDTR_AR_BYTES, 0x10000);

        let _ = vmwrite(GUEST_DR7, 0x400);
        let _ = vmwrite(GUEST_INTERRUPTIBILITY_INFO, 0);
        let _ = vmwrite(GUEST_ACTIVITY_STATE, 0);
        let _ = vmwrite(GUEST_PENDING_DBG_EXCEPTIONS, 0);
        let _ = vmwrite(GUEST_SYSENTER_CS, 0);
        let _ = vmwrite(GUEST_SYSENTER_ESP, 0);
        let _ = vmwrite(GUEST_SYSENTER_EIP, 0);
        let _ = vmwrite(VMCS_LINK_POINTER, u64::MAX);
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn update_vmcs_dynamic(
    caps: &VmxCaps,
    gdtr: &vmenter::DescriptorTableReg,
    idtr: &vmenter::DescriptorTableReg,
    host_cr0: u64,
    host_cr4: u64,
    eptp: u64,
    state: &VmVcpuState,
    use_ug: bool,
    cr0_fixed0: u64,
    cr0_fixed1: u64,
    cr4_fixed0: u64,
    cr4_fixed1: u64,
) {
    // SAFETY: Caller has active launched VMCS via `vmptrld` at Ring 0 with IF=0.
    unsafe {
        let _ = vmwrite(EPT_POINTER, eptp);
        write_host_dynamic(gdtr, idtr, host_cr0, host_cr4);
        let mode_changed = write_guest_core_and_mode_controls(
            caps, state, use_ug, cr0_fixed0, cr0_fixed1, cr4_fixed0, cr4_fixed1,
        );
        let explicit_sregs = (state.flags & VCPU_FLAG_SYNC_SREGS) != 0;
        let sync_sregs = explicit_sregs || mode_changed;
        if sync_sregs {
            write_guest_segments(state, use_ug, explicit_sregs);
        } else {
            // Propagate explicit host updates to GDTR/IDTR even without VCPU_FLAG_SYNC_SREGS.
            if state.gdtr_base != vmread(GUEST_GDTR_BASE)
                || u64::from(state.gdtr_limit) != vmread(GUEST_GDTR_LIMIT)
            {
                let _ = vmwrite(GUEST_GDTR_BASE, state.gdtr_base);
                let _ = vmwrite(GUEST_GDTR_LIMIT, u64::from(state.gdtr_limit));
            }
            if state.idtr_base != vmread(GUEST_IDTR_BASE)
                || u64::from(state.idtr_limit) != vmread(GUEST_IDTR_LIMIT)
            {
                let _ = vmwrite(GUEST_IDTR_BASE, state.idtr_base);
                let _ = vmwrite(GUEST_IDTR_LIMIT, u64::from(state.idtr_limit));
            }
        }
    }
}

/// Self-verifies Hypervisor v2 hardware Intel VT-x + 4-level EPT during `BootMode::Ok`:
///
/// 1. Persistent `VMRESUME` across >= 100 consecutive VM-Exits (`OUT 0x3F8` loop).
/// 2. Live Virtual IRQ Injection (vector `0x30` through real 64-bit GDT + IDT + `IRETQ`).
/// 3. Live Unrestricted Guest 16-bit Real Mode (`CR0.PE=0, PG=0`, `CS=0x0000, IP=0x7C00`).
/// 4. Exact `free_before == free_after` frame reclamation after `teardown_vmcs`.
pub(crate) fn verify(memory: &mut Memory) {
    let caps = probe_caps();
    if !caps.vmx || !caps.ept {
        if let Some(mut serial) = Serial::take() {
            let _ = writeln!(
                serial,
                "RUSTIC VMX supported={} ept={} verified=0",
                u8::from(caps.vmx),
                u8::from(caps.ept)
            );
            serial.flush();
        }
        return;
    }

    let free_before = memory.free_frames();
    let vmcs_phys = memory.alloc_zeroed_frame().expect("vmx verify vmcs");
    let ept_root = memory.alloc_zeroed_frame().expect("vmx verify ept root");
    let mut guest_frames = Vec::new();
    for _ in 0..8 {
        guest_frames.push(memory.alloc_zeroed_frame().expect("vmx verify guest ram"));
    }

    let hhdm = memory.hhdm();
    // Guest physical layout (`0x0000..0x8000`, identity mapped via 2 MiB page):
    // - GPA 0x0000: 64-bit GDT (null, 0x08 64-bit CS, 0x10 flat DS/SS) required by IDT/IRETQ
    // - GPA 0x1000: PML4 -> GPA 0x2000 (PDPT) -> GPA 0x3000 (PD, 2 MiB identity page at 0x0)
    // - GPA 0x4000: 64-bit guest code (105x OUT 0x3F8 loop + STI + VMCALL + IRQ check + HLT)
    // - GPA 0x4100: 64-bit vector 0x30 ISR (`inc qword ptr [0x6800]; iretq`)
    // - GPA 0x5000..0x6000: guest stack (`RSP = 0x5FF0`)
    // - GPA 0x6000: 64-bit IDT (gate 0x30 at 0x6300 -> 0x4100); IRQ counter qword at 0x6800
    // - GPA 0x7000: 16-bit Unrestricted Guest Real Mode payload at offset 0xC00 (GPA 0x7C00)
    // SAFETY: Newly allocated zeroed guest RAM frames owned exclusively by this self-test.
    unsafe {
        // Minimal 64-bit GDT at GPA 0x0000
        let gdt = (hhdm + guest_frames[0]) as *mut u64;
        gdt.add(0).write_volatile(0);
        gdt.add(1).write_volatile(0x00AF_9B00_0000_FFFF); // 0x08: 64-bit Ring-0 CS
        gdt.add(2).write_volatile(0x00CF_9300_0000_FFFF); // 0x10: Ring-0 DS/SS

        // 4-level identity page tables at GPA 0x1000..0x4000
        ((hhdm + guest_frames[1]) as *mut u64).write_volatile(0x2000 | 0x3);
        ((hhdm + guest_frames[2]) as *mut u64).write_volatile(0x3000 | 0x3);
        ((hhdm + guest_frames[3]) as *mut u64).write_volatile(0x83);

        // 64-bit guest payload at GPA 0x4000:
        //   mov ecx, 105              ; b9 69 00 00 00
        //   mov eax, 0x42             ; b8 42 00 00 00
        //   mov edx, 0x3f8            ; ba f8 03 00 00
        // loop:
        //   out dx, al                ; ee
        //   dec ecx                   ; ff c9
        //   jnz loop                  ; 75 fb
        //   mov eax, 0x1337           ; b8 37 13 00 00
        //   sti                       ; fb
        //   nop                       ; 90
        //   vmcall                    ; 0f 01 c1
        //   nop                       ; 90
        //   mov rax, qword [0x6800]   ; 48 8b 04 25 00 68 00 00
        //   vmcall                    ; 0f 01 c1
        //   hlt                       ; f4
        let code64: [u8; 43] = [
            0xB9, 0x69, 0x00, 0x00, 0x00, 0xB8, 0x42, 0x00, 0x00, 0x00, 0xBA, 0xF8, 0x03, 0x00,
            0x00, 0xEE, 0xFF, 0xC9, 0x75, 0xFB, 0xB8, 0x37, 0x13, 0x00, 0x00, 0xFB, 0x90, 0x0F,
            0x01, 0xC1, 0x90, 0x48, 0x8B, 0x04, 0x25, 0x00, 0x68, 0x00, 0x00, 0x0F, 0x01, 0xC1,
            0xF4,
        ];
        let code_dst = (hhdm + guest_frames[4]) as *mut u8;
        core::ptr::copy_nonoverlapping(code64.as_ptr(), code_dst, code64.len());

        // 64-bit ISR for vector 0x30 at GPA 0x4100:
        //   inc qword ptr [0x6800]    ; 48 ff 04 25 00 68 00 00
        //   iretq                     ; 48 cf
        let isr64: [u8; 10] = [0x48, 0xFF, 0x04, 0x25, 0x00, 0x68, 0x00, 0x00, 0x48, 0xCF];
        core::ptr::copy_nonoverlapping(isr64.as_ptr(), code_dst.add(0x100), isr64.len());

        // 64-bit IDT entry 0x30 at GPA 0x6000 + 0x30 * 16 = 0x6300 -> handler 0x4100, CS=0x08, gate=0x8E
        let isr_rip = 0x4100u64;
        let idt_lo: u64 = (isr_rip & 0xFFFF)
            | (0x0008u64 << 16)
            | (0x8Eu64 << 40)
            | (((isr_rip >> 16) & 0xFFFF) << 48);
        let idt_hi: u64 = isr_rip >> 32;
        let idt_entry = (hhdm + guest_frames[6] + 0x30 * 16) as *mut u64;
        idt_entry.add(0).write_volatile(idt_lo);
        idt_entry.add(1).write_volatile(idt_hi);

        // 16-bit Real Mode payload at GPA 0x7C00 (offset 0xC00 in guest_frames[7]):
        //   mov al, 0x55              ; b0 55
        //   mov dx, 0x3f8             ; ba f8 03
        //   out dx, al                ; ee
        //   hlt                       ; f4
        let code16: [u8; 7] = [0xB0, 0x55, 0xBA, 0xF8, 0x03, 0xEE, 0xF4];
        let rm_dst = (hhdm + guest_frames[7] + 0xC00) as *mut u8;
        core::ptr::copy_nonoverlapping(code16.as_ptr(), rm_dst, code16.len());
    }

    let mut ept_tables = Vec::new();
    ept::map_ept_pages(
        memory,
        ept_root,
        &mut ept_tables,
        0x0000,
        &guest_frames,
        EPT_RWX,
        caps.ept_wb,
    )
    .expect("vmx verify map ept");

    // Re-enter cleanly if a host external interrupt or interrupt-window exit arrives.
    let run_until_guest_exit = |ctx: &mut VmxRunState, vcpu: &mut VmVcpuState| -> u32 {
        for _ in 0..32 {
            let reason = run_vcpu_state(hhdm, ctx, vcpu);
            if reason == EXIT_EXTERNAL_INTERRUPT {
                continue;
            }
            if reason == EXIT_INTERRUPT_WINDOW && vcpu.inject_irq_pending != 0 {
                continue;
            }
            return reason;
        }
        EXIT_EXTERNAL_INTERRUPT
    };

    // Part 1 & 2: 64-bit persistent VMRESUME (>= 100 exits) + live Virtual IRQ 0x30 injection.
    let mut ctx = VmxRunState {
        vmxon_phys: 0,
        vmcs_phys,
        ept_root_phys: ept_root,
        initialized: false,
        launched: false,
        cpu: None,
        ept_dirty: true,
        vmresume_count: 0,
        guest_msrs: GuestSyscallMsrs::default(),
    };
    let mut vcpu = VmVcpuState::new_long_mode(0x4000, 0x5FF0, 0x1000);
    vcpu.gdtr_base = 0x0000;
    vcpu.gdtr_limit = 0x1F;
    vcpu.idtr_base = 0x6000;
    vcpu.idtr_limit = 0x07FF;

    let mut io_port = 0u16;
    let mut io_byte = 0u32;
    for iter in 0..105u32 {
        let reason = run_until_guest_exit(&mut ctx, &mut vcpu);
        io_port = vcpu.io_port;
        io_byte = vcpu.io_data & 0xFF;
        assert!(
            reason == EXIT_IO && io_port == 0x3F8 && io_byte == 0x42,
            "VMX verify IO iter {iter} failed: exit={reason} vm_err={} port={io_port:#x} byte={io_byte:#x}",
            vcpu.vm_instr_error
        );
        if iter > 0 {
            assert!(
                (vcpu.flags & VCPU_FLAG_RESUMED) != 0,
                "VMX verify iter {iter} did not take persistent VMRESUME path"
            );
        }
        vcpu.rip = vcpu.rip.wrapping_add(u64::from(vcpu.exit_instr_len));
    }
    assert!(
        ctx.vmresume_count >= 100 && vcpu.vmresume_count >= 100,
        "VMX verify expected >=100 VMRESUMEs, got ctx={} state={}",
        ctx.vmresume_count,
        vcpu.vmresume_count
    );

    // Guest executes STI; NOP; VMCALL (rax = 0x1337).
    let r_vmcall1 = run_until_guest_exit(&mut ctx, &mut vcpu);
    let vmcall_rax = vcpu.rax;
    assert!(
        r_vmcall1 == EXIT_VMCALL && vmcall_rax == 0x1337,
        "VMX verify VMCALL 1 failed: exit={r_vmcall1} vm_err={} rax={vmcall_rax:#x}",
        vcpu.vm_instr_error
    );
    vcpu.rip = vcpu.rip.wrapping_add(u64::from(vcpu.exit_instr_len));

    // Queue virtual IRQ 0x30 and resume: guest ISR increments [0x6800], IRETQs, loads RAX=[0x6800], VMCALLs.
    vcpu.queue_irq(0x30);
    let r_vmcall2 = run_until_guest_exit(&mut ctx, &mut vcpu);
    let irq_hits = vcpu.rax;
    assert!(
        r_vmcall2 == EXIT_VMCALL && irq_hits == 1 && vcpu.inject_irq_pending == 0,
        "VMX verify virtual IRQ 0x30 failed: exit={r_vmcall2} vm_err={} irq_hits={irq_hits} pending={}",
        vcpu.vm_instr_error,
        vcpu.inject_irq_pending
    );
    vcpu.rip = vcpu.rip.wrapping_add(u64::from(vcpu.exit_instr_len));

    let r_hlt = run_until_guest_exit(&mut ctx, &mut vcpu);
    assert!(
        r_hlt == EXIT_HLT,
        "VMX verify HLT failed: exit={r_hlt} vm_err={}",
        vcpu.vm_instr_error
    );

    let resumes = ctx.vmresume_count;
    teardown_vmcs(ctx.vmcs_phys, ctx.cpu);

    // Part 3: Live Unrestricted Guest 16-bit Real Mode (`CR0.PE=0, PG=0`, `CS=0x0000, IP=0x7C00`).
    let unrestricted = if caps.unrestricted_guest {
        // SAFETY: `vmcs_phys` was just `VMCLEAR`'d by `teardown_vmcs` and is owned exclusively here.
        unsafe {
            ((hhdm + vmcs_phys) as *mut u8).write_bytes(0, PAGE_SIZE as usize);
        }
        let mut rm_ctx = VmxRunState {
            vmxon_phys: 0,
            vmcs_phys,
            ept_root_phys: ept_root,
            initialized: false,
            launched: false,
            cpu: None,
            ept_dirty: true,
            vmresume_count: 0,
            guest_msrs: GuestSyscallMsrs::default(),
        };
        let mut rm_vcpu = VmVcpuState::new_real_mode(0x0000, 0x7C00, 0x5FF0);
        let r_rm_io = run_until_guest_exit(&mut rm_ctx, &mut rm_vcpu);
        let rm_port = rm_vcpu.io_port;
        let rm_byte = rm_vcpu.io_data & 0xFF;
        assert!(
            r_rm_io == EXIT_IO && rm_port == 0x3F8 && rm_byte == 0x55,
            "VMX verify real-mode IO failed: exit={r_rm_io} vm_err={} port={rm_port:#x} byte={rm_byte:#x}",
            rm_vcpu.vm_instr_error
        );
        rm_vcpu.rip = rm_vcpu.rip.wrapping_add(u64::from(rm_vcpu.exit_instr_len));

        let r_rm_hlt = run_until_guest_exit(&mut rm_ctx, &mut rm_vcpu);
        assert!(
            r_rm_hlt == EXIT_HLT,
            "VMX verify real-mode HLT failed: exit={r_rm_hlt} vm_err={}",
            rm_vcpu.vm_instr_error
        );
        teardown_vmcs(rm_ctx.vmcs_phys, rm_ctx.cpu);
        1u8
    } else {
        0u8
    };

    // Tear down every single allocated frame and assert zero leaks!
    for f in ept_tables {
        memory.free_frame(f);
    }
    for f in guest_frames {
        memory.free_frame(f);
    }
    memory.free_frame(ept_root);
    memory.free_frame(vmcs_phys);
    let free_after = memory.free_frames();
    assert_eq!(free_before, free_after, "VMX verify leaked physical frames");

    if let Some(mut serial) = Serial::take() {
        let _ = writeln!(
            serial,
            "RUSTIC VMX supported=1 ept=1 vmresume={resumes} irq_inject=1 unrestricted={unrestricted} io_port=0x{io_port:03x} io_byte=0x{io_byte:02x} vmcall_rax=0x{vmcall_rax:x} hlt=1 reclaimed=1 free_before={free_before} free_after={free_after} verified=1"
        );
        serial.flush();
    }
}
