// SPDX-License-Identifier: Apache-2.0
use super::super::msr;
use super::Error;
use core::sync::atomic::{AtomicBool, Ordering};

const CR4_PGE: u64 = 1 << 7;
const CR4_UMIP: u64 = 1 << 11;
const CR4_LA57: u64 = 1 << 12;
const CR4_PCIDE: u64 = 1 << 17;
const CR4_SMEP: u64 = 1 << 20;
const CR4_SMAP: u64 = 1 << 21;

const CPUID_7_EBX_SMEP: u32 = 1 << 7;
const CPUID_7_EBX_SMAP: u32 = 1 << 20;
const CPUID_7_ECX_UMIP: u32 = 1 << 2;

static SMEP_ENABLED: AtomicBool = AtomicBool::new(false);
static SMAP_ENABLED: AtomicBool = AtomicBool::new(false);
static UMIP_ENABLED: AtomicBool = AtomicBool::new(false);

/// Hardware Ring-0 / Ring-3 CPU hardening capabilities active on the BSP and APs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CpuHardening {
    pub(crate) smep: bool,
    pub(crate) smap: bool,
    pub(crate) umip: bool,
}

/// Returns which x86_64 CPU hardening features (`SMEP`, `SMAP`, `UMIP`) are active.
pub(crate) fn hardening_status() -> CpuHardening {
    CpuHardening {
        smep: SMEP_ENABLED.load(Ordering::Acquire),
        smap: SMAP_ENABLED.load(Ordering::Acquire),
        umip: UMIP_ENABLED.load(Ordering::Acquire),
    }
}

/// Query CPUID leaf 7 subleaf 0 on the calling CPU for SMEP/SMAP/UMIP support.
fn detect_hardening() -> CpuHardening {
    let max_leaf = core::arch::x86_64::__cpuid(0).eax;
    if max_leaf < 7 {
        return CpuHardening::default();
    }
    let leaf7 = core::arch::x86_64::__cpuid_count(7, 0);
    CpuHardening {
        smep: (leaf7.ebx & CPUID_7_EBX_SMEP) != 0,
        smap: (leaf7.ebx & CPUID_7_EBX_SMAP) != 0,
        umip: (leaf7.ecx & CPUID_7_ECX_UMIP) != 0,
    }
}

pub(super) fn root() -> u64 {
    let value: u64;
    // SAFETY: R0 kernel runs at ring 0. No PCID is used.
    unsafe {
        core::arch::asm!("mov {}, cr3", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value & 0x000f_ffff_ffff_f000
}

const PAT_LAYOUT: u64 = 0x0007_0105_0007_0406;

/// Programs this CPU's Page Attribute Table: entries 0-3 keep their reset types (`WB`, `WT`,
/// `UC-`, `UC`), 4 is `WP` and 5 is `WC`. Limine 12.8.0 hands over the same entries 0-5, so no
/// live mapping changes type and the cache/TLB flush sequence for a PAT change is not needed.
///
/// Must run on every CPU before it uses a write-combining mapping.
pub(crate) fn program_pat() {
    // SAFETY: Ring 0 with IF=0 during CPU bring-up. PAT exists on every x86_64 CPU, all
    // eight types are architecturally valid, and entries used by live mappings are unchanged.
    unsafe { msr::write(msr::IA32_PAT, PAT_LAYOUT) };
}

/// Whether this CPU runs with the layout the device mapping bits rely on.
pub(crate) fn pat_programmed() -> bool {
    // SAFETY: Ring 0; IA32_PAT is readable on every x86_64 CPU.
    unsafe { msr::read(msr::IA32_PAT) == PAT_LAYOUT }
}

pub(super) fn protection() -> Result<(), Error> {
    let cr4: u64;
    let mut cr0: u64;
    let low: u32;
    let high: u32;
    // CPUID is available on x86_64; query only supported leaves before enabling NX.
    let extended = core::arch::x86_64::__cpuid(0x8000_0000);
    if extended.eax < 0x8000_0001 || core::arch::x86_64::__cpuid(0x8000_0001).edx & (1 << 20) == 0 {
        return Err(Error::UnsupportedCpu);
    }
    let hardening = detect_hardening();
    let mut cr4_hardening = 0u64;
    if hardening.smep {
        cr4_hardening |= CR4_SMEP;
    }
    if hardening.smap {
        cr4_hardening |= CR4_SMAP;
    }
    if hardening.umip {
        cr4_hardening |= CR4_UMIP;
    }
    // SAFETY: Ring 0 bootstrap; refuse five-level paging/PCID. PGE is disabled to
    // flush old global translations; our new tables do not install global entries.
    // Supported SMEP/SMAP/UMIP bits were validated via CPUID leaf 7 subleaf 0.
    unsafe {
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        if cr4 & (CR4_LA57 | CR4_PCIDE) != 0 {
            return Err(Error::UnsupportedCpu);
        }
        let next_cr4 = (cr4 & !CR4_PGE) | cr4_hardening;
        core::arch::asm!("mov cr4, {}", in(reg) next_cr4, options(nostack));
        if hardening.smap {
            // Clear RFLAGS.AC so SMAP enforcement takes effect immediately.
            core::arch::asm!("clac", options(nomem, nostack));
        }
        core::arch::asm!("rdmsr", in("ecx") 0xc000_0080u32, out("eax") low, out("edx") high, options(nostack));
        core::arch::asm!("wrmsr", in("ecx") 0xc000_0080u32, in("eax") (low | (1 << 11)), in("edx") high, options(nostack));
        core::arch::asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        cr0 |= 1 << 16;
        core::arch::asm!("mov cr0, {}", in(reg) cr0, options(nostack));
    }
    program_pat();
    SMEP_ENABLED.store(hardening.smep, Ordering::Release);
    SMAP_ENABLED.store(hardening.smap, Ordering::Release);
    UMIP_ENABLED.store(hardening.umip, Ordering::Release);
    Ok(())
}

/// Caller must preserve executable code, stack and interrupt mappings across switch.
pub(super) unsafe fn activate(root: u64) {
    // SAFETY: Caller owns the aligned root and all required mappings. No PCID/PGE.
    unsafe {
        core::arch::asm!("mov cr3, {}", in(reg) root, options(nostack));
    }
}

pub(super) fn invalidate(address: u64) {
    // SAFETY: Ring 0; single CPU, caller cleared/changed this entry before flushing.
    unsafe {
        core::arch::asm!("invlpg [{}]", in(reg) address, options(nostack, preserves_flags));
    }
}
