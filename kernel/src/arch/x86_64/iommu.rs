// SPDX-License-Identifier: Apache-2.0
//! Intel VT-d IOMMU hardware DMA isolation (`ACPI DMAR` + Second-Level Page Tables).
//!
//! When an Intel VT-d DMA Remapping Hardware Unit (`DRHD`) is present in ACPI `DMAR`,
//! configures a legacy Root Table -> Context Table (`TT = 00` translated, NEVER pass-through)
//! -> dynamic 3-level (39-bit) or 4-level (48-bit) Second-Level Page Table (SLPT).
//!
//! Default-deny DMA invariant: initially ZERO physical RAM frames are mapped in the SLPT.
//! Only frames explicitly allocated via `Memory::alloc_user_dma` / `Memory::allocate_dma`
//! are mapped (`R | W`) into the SLPT, and `unmap_dma_range` unmaps them, reclaims empty
//! SLPT intermediate/leaf pages cleanly (preserving `free_before == free_after`), and issues
//! a real hardware IOTLB global invalidation before the frames return to the allocator.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering, fence};

use rustic_kernel::{acpi::Dmar, memory::PAGE_SIZE};

use super::memory::Memory;

const VER_REG: usize = 0x00;
const CAP_REG: usize = 0x08;
const ECAP_REG: usize = 0x10;
const GCMD_REG: usize = 0x18;
const GSTS_REG: usize = 0x1C;
const RTADDR_REG: usize = 0x20;
const CCMD_REG: usize = 0x28;

const GCMD_PRESERVE_MASK: u32 = 0x96FF_FFFF;
const GCMD_SRTP: u32 = 1 << 30;
const GCMD_TE: u32 = 1 << 31;

const CCMD_ICC: u64 = 1 << 63;
const CCMD_CIRG_GLOBAL: u64 = 1 << 61;

const IOTLB_IVT: u64 = 1 << 63;
const IOTLB_IIRG_GLOBAL: u64 = 1 << 60;
const IOTLB_DR: u64 = 1 << 49;
const IOTLB_DW: u64 = 1 << 48;

const SLPT_RW: u64 = 0x3; // Bit 0 = Read, Bit 1 = Write
const SLPT_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
const DOMAIN_ID: u64 = 1;
const POLL_BUDGET: usize = 1_000_000;

static IOMMU_LOCK: AtomicBool = AtomicBool::new(false);
static IOMMU_UNITS: AtomicU64 = AtomicU64::new(0);
static IOMMU_ENABLED: AtomicBool = AtomicBool::new(false);
static IOMMU_MMIO_VA: AtomicU64 = AtomicU64::new(0);
static IOMMU_IOTLB_OFF: AtomicU64 = AtomicU64::new(0);
static IOMMU_ROOT_PHYS: AtomicU64 = AtomicU64::new(0);
static IOMMU_SHARED_CTX_PHYS: AtomicU64 = AtomicU64::new(0);
static IOMMU_SLPT_ROOT_PHYS: AtomicU64 = AtomicU64::new(0);
static IOMMU_LEVELS: AtomicU8 = AtomicU8::new(0);
static IOMMU_MAPPED_PAGES: AtomicU64 = AtomicU64::new(0);
static IOMMU_IOTLB_FLUSHES: AtomicU64 = AtomicU64::new(0);
static IOMMU_PASSTHROUGH_DEVS: AtomicU64 = AtomicU64::new(0);

/// Per-bus dedicated VT-d Context Table slots for isolated Driver-Domain VM passthrough (`M72`).
/// Protected exclusively by `IOMMU_LOCK`: `(in_use, bus, ctx_phys, active_dev_count)`.
static mut PASSTHROUGH_BUSES: [(bool, u8, u64, u16); 8] = [(false, 0, 0, 0); 8];

/// Live status summary reported in `RUSTIC SMP` / `RUSTIC HARDWARE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IommuStatus {
    pub(crate) units: u64,
    pub(crate) enabled: bool,
    pub(crate) levels: u8,
    pub(crate) mapped_pages: u64,
    pub(crate) iotlb_flushes: u64,
}

fn lock_iommu() {
    while IOMMU_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

fn unlock_iommu() {
    IOMMU_LOCK.store(false, Ordering::Release);
}

fn read32(va: u64, off: usize) -> u32 {
    debug_assert!(va != 0 && off + 4 <= PAGE_SIZE as usize && off.is_multiple_of(4));
    // SAFETY: `va` is a kernel-mapped uncached 4 KiB Intel VT-d DRHD MMIO page
    // that stays mapped for the lifetime of the kernel.
    unsafe { ((va as usize + off) as *const u32).read_volatile() }
}

fn write32(va: u64, off: usize, val: u32) {
    debug_assert!(va != 0 && off + 4 <= PAGE_SIZE as usize && off.is_multiple_of(4));
    // SAFETY: `va` is a kernel-mapped uncached 4 KiB Intel VT-d DRHD MMIO page
    // and callers serialize MMIO writes under `IOMMU_LOCK`.
    unsafe { ((va as usize + off) as *mut u32).write_volatile(val) }
}

fn read64(va: u64, off: usize) -> u64 {
    debug_assert!(va != 0 && off + 8 <= PAGE_SIZE as usize && off.is_multiple_of(8));
    // SAFETY: `va` is a kernel-mapped uncached 4 KiB Intel VT-d DRHD MMIO page.
    unsafe { ((va as usize + off) as *const u64).read_volatile() }
}

fn write64(va: u64, off: usize, val: u64) {
    debug_assert!(va != 0 && off + 8 <= PAGE_SIZE as usize && off.is_multiple_of(8));
    // SAFETY: `va` is a kernel-mapped uncached 4 KiB Intel VT-d DRHD MMIO page
    // and callers serialize MMIO writes under `IOMMU_LOCK`.
    unsafe { ((va as usize + off) as *mut u64).write_volatile(val) }
}

fn read_table_u64(hhdm: u64, table_phys: u64, index: usize) -> u64 {
    debug_assert!(index < 512 && table_phys.is_multiple_of(PAGE_SIZE));
    // SAFETY: `table_phys` is an owned, zero-initialized 4 KiB VT-d table frame
    // mapped in HHDM; callers hold `IOMMU_LOCK`.
    unsafe {
        ((hhdm + table_phys) as *const u64)
            .add(index)
            .read_volatile()
    }
}

fn write_table_u64(hhdm: u64, table_phys: u64, index: usize, value: u64) {
    debug_assert!(index < 512 && table_phys.is_multiple_of(PAGE_SIZE));
    // SAFETY: `table_phys` is an owned 4 KiB VT-d table frame mapped in HHDM;
    // callers hold `IOMMU_LOCK` and issue hardware invalidations after updates.
    unsafe {
        ((hhdm + table_phys) as *mut u64)
            .add(index)
            .write_volatile(value);
    }
}

fn table_is_empty(hhdm: u64, table_phys: u64) -> bool {
    for idx in 0..512 {
        if read_table_u64(hhdm, table_phys, idx) != 0 {
            return false;
        }
    }
    true
}

fn flush_context_global(va: u64) -> bool {
    write64(va, CCMD_REG, CCMD_ICC | CCMD_CIRG_GLOBAL);
    for _ in 0..POLL_BUDGET {
        if read64(va, CCMD_REG) & CCMD_ICC == 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

fn flush_iotlb_global(va: u64, iotlb_off: usize) -> bool {
    if iotlb_off + 8 > PAGE_SIZE as usize {
        return false;
    }
    write64(
        va,
        iotlb_off,
        IOTLB_IVT | IOTLB_IIRG_GLOBAL | IOTLB_DR | IOTLB_DW,
    );
    for _ in 0..POLL_BUDGET {
        if read64(va, iotlb_off) & IOTLB_IVT == 0 {
            IOMMU_IOTLB_FLUSHES.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// Initializes the primary Intel VT-d DRHD unit discovered in ACPI `DMAR`.
///
/// Allocates Root Table, Context Table, and SLPT Root permanently at boot (prior to
/// runtime frame-leak measurements), sets every PCI device to Second-Level Translated
/// mode (`TT = 00`, zero RAM mapped initially), and enables hardware translation (`TE`).
pub(crate) fn initialize(memory: &mut Memory, dmar: &Dmar) -> IommuStatus {
    let unit_count = dmar.drhd_units.len() as u64;
    IOMMU_UNITS.store(unit_count, Ordering::Release);
    if unit_count == 0 {
        return status();
    }

    // Prefer the segment-0 `INCLUDE_PCI_ALL` unit, falling back to the first DRHD unit.
    let unit = dmar
        .drhd_units
        .iter()
        .find(|u| u.segment == 0 && u.includes_all_pci())
        .unwrap_or(&dmar.drhd_units[0]);

    if unit.register_base == 0 || !unit.register_base.is_multiple_of(PAGE_SIZE) {
        return status();
    }

    let Ok(va) = memory.map_mmio(unit.register_base, 1) else {
        return status();
    };
    let ver = read32(va, VER_REG);
    if ver == 0 || ver == u32::MAX {
        return status();
    }

    let cap = read64(va, CAP_REG);
    let ecap = read64(va, ECAP_REG);
    let sagaw = (cap >> 8) & 0x1F;
    // Choose 3-level 39-bit SLPT (SAGAW bit 1, AW=1) if supported, else 4-level 48-bit (bit 2, AW=2).
    let (levels, aw_code): (u8, u64) = if sagaw & (1 << 1) != 0 {
        (3, 0b001)
    } else if sagaw & (1 << 2) != 0 {
        (4, 0b010)
    } else {
        return status();
    };

    let iro = (((ecap >> 8) & 0x3FF) as usize) * 16;
    let iotlb_off = iro + 8;
    if iotlb_off + 8 > PAGE_SIZE as usize {
        return status();
    }

    let Ok(root_phys) = memory.alloc_zeroed_frame() else {
        return status();
    };
    let Ok(ctx_phys) = memory.alloc_zeroed_frame() else {
        memory.free_frame(root_phys);
        return status();
    };
    let Ok(slpt_root_phys) = memory.alloc_zeroed_frame() else {
        memory.free_frame(ctx_phys);
        memory.free_frame(root_phys);
        return status();
    };

    let hhdm = memory.hhdm();
    // Populate all 256 bus slots in Root Table pointing to our shared Context Table.
    let root_lo = (ctx_phys & SLPT_ADDR_MASK) | 1;
    for bus in 0..256usize {
        write_table_u64(hhdm, root_phys, bus * 2, root_lo);
        write_table_u64(hhdm, root_phys, bus * 2 + 1, 0);
    }

    // Populate all 256 (device, function) slots in Context Table with TT = 00 (SLPT translated)
    // and DOMAIN_ID = 1 pointing to our initially empty Second-Level Page Table.
    let ctx_lo = (slpt_root_phys & SLPT_ADDR_MASK) | 1; // P=1, TT=00 (translated)
    let ctx_hi = (DOMAIN_ID << 8) | aw_code;
    for devfn in 0..256usize {
        write_table_u64(hhdm, ctx_phys, devfn * 2, ctx_lo);
        write_table_u64(hhdm, ctx_phys, devfn * 2 + 1, ctx_hi);
    }
    fence(Ordering::SeqCst);

    // Program RTADDR and assert SRTP (Set Root Table Pointer).
    write64(va, RTADDR_REG, root_phys & SLPT_ADDR_MASK);
    let gsts = read32(va, GSTS_REG);
    write32(va, GCMD_REG, (gsts & GCMD_PRESERVE_MASK) | GCMD_SRTP);
    let mut srtp_ok = false;
    for _ in 0..POLL_BUDGET {
        if read32(va, GSTS_REG) & GCMD_SRTP != 0 {
            srtp_ok = true;
            break;
        }
        core::hint::spin_loop();
    }
    if !srtp_ok {
        return status();
    }

    // Globally flush context cache & IOTLB before enabling DMA translation.
    if !flush_context_global(va) || !flush_iotlb_global(va, iotlb_off) {
        return status();
    }

    // Enable hardware VT-d DMA Translation (TE = 1).
    let gsts_after_srtp = read32(va, GSTS_REG);
    write32(
        va,
        GCMD_REG,
        (gsts_after_srtp & GCMD_PRESERVE_MASK) | GCMD_TE,
    );
    let mut te_ok = false;
    for _ in 0..POLL_BUDGET {
        if read32(va, GSTS_REG) & GCMD_TE != 0 {
            te_ok = true;
            break;
        }
        core::hint::spin_loop();
    }
    if !te_ok {
        return status();
    }

    IOMMU_MMIO_VA.store(va, Ordering::Release);
    IOMMU_IOTLB_OFF.store(iotlb_off as u64, Ordering::Release);
    IOMMU_ROOT_PHYS.store(root_phys, Ordering::Release);
    IOMMU_SHARED_CTX_PHYS.store(ctx_phys, Ordering::Release);
    IOMMU_SLPT_ROOT_PHYS.store(slpt_root_phys, Ordering::Release);
    IOMMU_LEVELS.store(levels, Ordering::Release);
    IOMMU_ENABLED.store(true, Ordering::Release);

    // Map any firmware-declared RMRR ranges if present.
    for rmrr in &dmar.rmrr_entries {
        if rmrr.limit_addr >= rmrr.base_addr {
            let start = rmrr.base_addr & !(PAGE_SIZE - 1);
            let end = (rmrr.limit_addr | (PAGE_SIZE - 1)).saturating_add(1);
            let pages = (end - start) / PAGE_SIZE;
            if pages > 0 && pages <= 256 {
                let _ = map_dma_range(memory, start, pages);
            }
        }
    }

    status()
}

/// Returns current Intel VT-d IOMMU telemetry.
pub(crate) fn status() -> IommuStatus {
    IommuStatus {
        units: IOMMU_UNITS.load(Ordering::Acquire),
        enabled: IOMMU_ENABLED.load(Ordering::Acquire),
        levels: IOMMU_LEVELS.load(Ordering::Acquire),
        mapped_pages: IOMMU_MAPPED_PAGES.load(Ordering::Acquire),
        iotlb_flushes: IOMMU_IOTLB_FLUSHES.load(Ordering::Acquire),
    }
}

/// Maps `[phys_base, phys_base + pages * 4096)` identity-addressed (`R | W`) into
/// the active Intel VT-d Second-Level Page Table and flushes the hardware IOTLB.
pub(crate) fn map_dma_range(memory: &mut Memory, phys_base: u64, pages: u64) -> Result<(), ()> {
    if !IOMMU_ENABLED.load(Ordering::Acquire) || pages == 0 {
        return Ok(());
    }
    lock_iommu();
    let res = map_dma_range_locked(memory, phys_base, pages);
    unlock_iommu();
    res
}

fn map_dma_range_locked(memory: &mut Memory, phys_base: u64, pages: u64) -> Result<(), ()> {
    let levels = IOMMU_LEVELS.load(Ordering::Relaxed);
    let root_phys = IOMMU_SLPT_ROOT_PHYS.load(Ordering::Relaxed);
    let va = IOMMU_MMIO_VA.load(Ordering::Relaxed);
    let iotlb_off = IOMMU_IOTLB_OFF.load(Ordering::Relaxed) as usize;
    let hhdm = memory.hhdm();

    let mut mapped = 0u64;
    while mapped < pages {
        let addr = phys_base + mapped * PAGE_SIZE;
        if map_single_page(memory, hhdm, root_phys, levels, addr).is_err() {
            for idx in 0..mapped {
                unmap_single_page(memory, hhdm, root_phys, levels, phys_base + idx * PAGE_SIZE);
            }
            fence(Ordering::SeqCst);
            let _ = flush_iotlb_global(va, iotlb_off);
            return Err(());
        }
        mapped += 1;
    }

    fence(Ordering::SeqCst);
    let _ = flush_iotlb_global(va, iotlb_off);
    Ok(())
}

/// Unmaps `[phys_base, phys_base + pages * 4096)` from the active Intel VT-d SLPT,
/// flushes the hardware IOTLB, and reclaims any empty SLPT intermediate/leaf pages.
pub(crate) fn unmap_dma_range(memory: &mut Memory, phys_base: u64, pages: u64) {
    if !IOMMU_ENABLED.load(Ordering::Acquire) || pages == 0 {
        return;
    }
    lock_iommu();
    let levels = IOMMU_LEVELS.load(Ordering::Relaxed);
    let root_phys = IOMMU_SLPT_ROOT_PHYS.load(Ordering::Relaxed);
    let va = IOMMU_MMIO_VA.load(Ordering::Relaxed);
    let iotlb_off = IOMMU_IOTLB_OFF.load(Ordering::Relaxed) as usize;
    let hhdm = memory.hhdm();

    for idx in 0..pages {
        unmap_single_page(memory, hhdm, root_phys, levels, phys_base + idx * PAGE_SIZE);
    }
    fence(Ordering::SeqCst);
    let _ = flush_iotlb_global(va, iotlb_off);
    unlock_iommu();
}

/// Assigns a single PCIe `(bus, device, function)` strictly to an isolated Driver-Domain VM's
/// Second-Level Page Table (`ept_root_phys`) under distinct VT-d `vm_domain_id` (`>= 2`).
///
/// Allocates a dedicated per-bus Context Table copy on demand so sibling devices on the same
/// PCIe bus remain safely isolated in host `DOMAIN_ID = 1`.
pub(crate) fn assign_device_to_vm_domain(
    memory: &mut Memory,
    bus: u8,
    device: u8,
    function: u8,
    vm_domain_id: u64,
    ept_root_phys: u64,
) -> Result<(), ()> {
    if !IOMMU_ENABLED.load(Ordering::Acquire) || vm_domain_id <= DOMAIN_ID {
        return Err(());
    }
    lock_iommu();
    let res = assign_device_locked(memory, bus, device, function, vm_domain_id, ept_root_phys);
    unlock_iommu();
    res
}

fn assign_device_locked(
    memory: &mut Memory,
    bus: u8,
    device: u8,
    function: u8,
    vm_domain_id: u64,
    ept_root_phys: u64,
) -> Result<(), ()> {
    let levels = IOMMU_LEVELS.load(Ordering::Relaxed);
    let root_phys = IOMMU_ROOT_PHYS.load(Ordering::Relaxed);
    let shared_ctx = IOMMU_SHARED_CTX_PHYS.load(Ordering::Relaxed);
    let va = IOMMU_MMIO_VA.load(Ordering::Relaxed);
    let iotlb_off = IOMMU_IOTLB_OFF.load(Ordering::Relaxed) as usize;
    let hhdm = memory.hhdm();

    // 4-level VT-d shares EPT PML4 directly; 3-level (39-bit) VT-d uses EPT PML4[0] (PDPT).
    let (vm_slpt_phys, aw_code) = if levels == 4 {
        (ept_root_phys & SLPT_ADDR_MASK, 0b010u64)
    } else if levels == 3 {
        let pml4e0 = read_table_u64(hhdm, ept_root_phys, 0);
        if pml4e0 & SLPT_RW == 0 {
            return Err(());
        }
        (pml4e0 & SLPT_ADDR_MASK, 0b001u64)
    } else {
        return Err(());
    };

    // SAFETY: Caller holds `IOMMU_LOCK`, serializing all accesses to `PASSTHROUGH_BUSES`.
    let ctx_phys = unsafe {
        let table = &mut *core::ptr::addr_of_mut!(PASSTHROUGH_BUSES);
        if let Some(slot) = table.iter_mut().find(|s| s.0 && s.1 == bus) {
            slot.3 = slot.3.saturating_add(1);
            slot.2
        } else {
            let free = table.iter_mut().find(|s| !s.0).ok_or(())?;
            let new_ctx = memory.alloc_zeroed_frame().map_err(|_| ())?;
            for idx in 0..512 {
                let v = read_table_u64(hhdm, shared_ctx, idx);
                write_table_u64(hhdm, new_ctx, idx, v);
            }
            *free = (true, bus, new_ctx, 1);
            write_table_u64(
                hhdm,
                root_phys,
                usize::from(bus) * 2,
                (new_ctx & SLPT_ADDR_MASK) | 1,
            );
            new_ctx
        }
    };

    let devfn = usize::from(((device & 0x1F) << 3) | (function & 0x07));
    let ctx_lo = (vm_slpt_phys & SLPT_ADDR_MASK) | 1; // P=1, TT=00 (SLPT translated)
    let ctx_hi = (vm_domain_id << 8) | aw_code;
    write_table_u64(hhdm, ctx_phys, devfn * 2, ctx_lo);
    write_table_u64(hhdm, ctx_phys, devfn * 2 + 1, ctx_hi);
    fence(Ordering::SeqCst);
    let _ = flush_context_global(va);
    let _ = flush_iotlb_global(va, iotlb_off);
    IOMMU_PASSTHROUGH_DEVS.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

/// Detaches a passthrough PCIe `(bus, device, function)` back to the host default-deny
/// VT-d domain (`DOMAIN_ID = 1`), reclaiming the per-bus Context Table frame when unused.
pub(crate) fn detach_device_to_host_domain(memory: &mut Memory, bus: u8, device: u8, function: u8) {
    if !IOMMU_ENABLED.load(Ordering::Acquire) {
        return;
    }
    lock_iommu();
    let levels = IOMMU_LEVELS.load(Ordering::Relaxed);
    let root_phys = IOMMU_ROOT_PHYS.load(Ordering::Relaxed);
    let shared_ctx = IOMMU_SHARED_CTX_PHYS.load(Ordering::Relaxed);
    let host_slpt = IOMMU_SLPT_ROOT_PHYS.load(Ordering::Relaxed);
    let va = IOMMU_MMIO_VA.load(Ordering::Relaxed);
    let iotlb_off = IOMMU_IOTLB_OFF.load(Ordering::Relaxed) as usize;
    let hhdm = memory.hhdm();
    let aw_code = if levels == 4 { 0b010u64 } else { 0b001u64 };

    let mut freed_ctx: Option<u64> = None;
    // SAFETY: Caller holds `IOMMU_LOCK`, serializing all accesses to `PASSTHROUGH_BUSES`.
    unsafe {
        let table = &mut *core::ptr::addr_of_mut!(PASSTHROUGH_BUSES);
        if let Some(slot) = table.iter_mut().find(|s| s.0 && s.1 == bus) {
            let ctx_phys = slot.2;
            let devfn = usize::from(((device & 0x1F) << 3) | (function & 0x07));
            write_table_u64(hhdm, ctx_phys, devfn * 2, (host_slpt & SLPT_ADDR_MASK) | 1);
            write_table_u64(hhdm, ctx_phys, devfn * 2 + 1, (DOMAIN_ID << 8) | aw_code);
            slot.3 = slot.3.saturating_sub(1);
            if slot.3 == 0 {
                write_table_u64(
                    hhdm,
                    root_phys,
                    usize::from(bus) * 2,
                    (shared_ctx & SLPT_ADDR_MASK) | 1,
                );
                freed_ctx = Some(ctx_phys);
                *slot = (false, 0, 0, 0);
            }
        }
    }
    fence(Ordering::SeqCst);
    let _ = flush_context_global(va);
    let _ = flush_iotlb_global(va, iotlb_off);
    if let Some(ctx_phys) = freed_ctx {
        memory.free_frame(ctx_phys);
    }
    IOMMU_PASSTHROUGH_DEVS.fetch_sub(1, Ordering::Relaxed);
    unlock_iommu();
}

fn slpt_index(addr: u64, level: u8) -> usize {
    let shift = 12 + u32::from(level - 1) * 9;
    ((addr >> shift) & 0x1FF) as usize
}

fn map_single_page(
    memory: &mut Memory,
    hhdm: u64,
    root_phys: u64,
    levels: u8,
    addr: u64,
) -> Result<(), ()> {
    let mut table_phys = root_phys;
    let mut lvl = levels;
    while lvl > 1 {
        let idx = slpt_index(addr, lvl);
        let entry = read_table_u64(hhdm, table_phys, idx);
        let next_phys = if entry & SLPT_RW != 0 {
            entry & SLPT_ADDR_MASK
        } else {
            let new_frame = memory.alloc_zeroed_frame().map_err(|_| ())?;
            write_table_u64(
                hhdm,
                table_phys,
                idx,
                (new_frame & SLPT_ADDR_MASK) | SLPT_RW,
            );
            new_frame
        };
        table_phys = next_phys;
        lvl -= 1;
    }
    let leaf_idx = slpt_index(addr, 1);
    let prev = read_table_u64(hhdm, table_phys, leaf_idx);
    write_table_u64(
        hhdm,
        table_phys,
        leaf_idx,
        (addr & SLPT_ADDR_MASK) | SLPT_RW,
    );
    if prev & SLPT_RW == 0 {
        IOMMU_MAPPED_PAGES.fetch_add(1, Ordering::Relaxed);
    }
    Ok(())
}

fn unmap_single_page(memory: &mut Memory, hhdm: u64, root_phys: u64, levels: u8, addr: u64) {
    let mut path_tables = [0u64; 4];
    let mut path_indices = [0usize; 4];
    let mut table_phys = root_phys;

    for depth in 0..usize::from(levels) {
        let lvl = levels - (depth as u8);
        let idx = slpt_index(addr, lvl);
        path_tables[depth] = table_phys;
        path_indices[depth] = idx;
        let entry = read_table_u64(hhdm, table_phys, idx);
        if entry & SLPT_RW == 0 {
            return;
        }
        if lvl > 1 {
            table_phys = entry & SLPT_ADDR_MASK;
        }
    }

    // Clear leaf PTE first.
    let leaf_depth = usize::from(levels - 1);
    write_table_u64(hhdm, path_tables[leaf_depth], path_indices[leaf_depth], 0);
    IOMMU_MAPPED_PAGES.fetch_sub(1, Ordering::Relaxed);

    // Reclaim empty intermediate/leaf SLPT tables upward (never freeing `root_phys`).
    let mut depth = leaf_depth;
    while depth > 0 {
        let child_phys = path_tables[depth];
        if !table_is_empty(hhdm, child_phys) {
            break;
        }
        let parent_phys = path_tables[depth - 1];
        let parent_idx = path_indices[depth - 1];
        write_table_u64(hhdm, parent_phys, parent_idx, 0);
        memory.free_frame(child_phys);
        depth -= 1;
    }
}
