// SPDX-License-Identifier: Apache-2.0
//! Intel VT-d IOMMU hardware DMA isolation (`ACPI DMAR` + Multi-DRHD + Per-Driver SLPTs).
//!
//! Initializes up to `MAX_DRHD_UNITS = 4` Intel VT-d DMA Remapping Hardware Units from
//! ACPI `DMAR`. Each DRHD unit runs a legacy Root Table -> Context Table (`TT = 00`
//! translated, NEVER pass-through) -> dynamic 3-level (39-bit) or 4-level (48-bit)
//! Second-Level Page Table (SLPT).
//!
//! Isolation model:
//! - `DOMAIN_ID = 1`: Host default-deny domain for unclaimed devices, firmware RMRRs,
//!   and kernel-owned `Memory::allocate_dma` buffers. Initially ZERO RAM is mapped.
//! - `DOMAIN_ID = 2..=17`: Per-driver isolated domains (`MAX_DRIVER_DOMAINS = 16`)
//!   for Ring-3 drivers claiming PCIe devices and allocating user DMA buffers. Each
//!   driver owns a private SLPT root so Device A can NEVER DMA into Device B's or the
//!   kernel's RAM.
//! - `DOMAIN_ID >= 34` (`vm_domain_id + 32`): Isolated Driver-Domain VM passthrough
//!   domains backed by each VM's EPT root, strictly disjoint from host and driver IDs.
//!
//! Zero-frame-leak invariant: unmapping DMA ranges reclaims empty SLPT intermediate
//! pages, unbinding the last custom device on a bus reclaims its per-bus Context Table,
//! and releasing a driver's last device + DMA range (or calling `release_owner_domain`)
//! frees its private SLPT root after hardware context/IOTLB invalidation.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering, fence};

use rustic_kernel::{
    acpi::{Dmar, Ivrs, MAX_RMRR_ENTRIES, MappedRunLog, RmrrRegion, plan_rmrr_regions},
    memory::PAGE_SIZE,
};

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

/// Host default-deny VT-d domain for kernel DMA and unclaimed PCIe devices.
const DOMAIN_ID: u64 = 1;
/// Maximum Intel VT-d DRHD units initialized concurrently from ACPI `DMAR`.
const MAX_DRHD_UNITS: usize = 4;
/// Maximum concurrent per-driver isolated VT-d domains (`DOMAIN_ID 2..=17`).
const MAX_DRIVER_DOMAINS: usize = 16;
/// First VT-d domain ID assigned to native Ring-3 driver domains (`2..=17`).
const DRIVER_DOMAIN_BASE: u64 = 2;
/// Offset applied to VM passthrough `vm_domain_id` (`>= 2`) so VM domain IDs (`>= 34`)
/// never collide with host (`1`) or Ring-3 driver domains (`2..=17`).
const VM_DOMAIN_OFFSET: u64 = 32;
/// Maximum PCIe buses with split per-bus Context Tables.
const MAX_PER_BUS_CONTEXTS: usize = 16;

const DEVFN_HOST: u8 = 0;
const DEVFN_VM: u8 = 0xFF;
const POLL_BUDGET: usize = 1_000_000;

static IOMMU_LOCK: AtomicBool = AtomicBool::new(false);
static IOMMU_UNITS: AtomicU64 = AtomicU64::new(0);
static IOMMU_ACTIVE_UNITS: AtomicU64 = AtomicU64::new(0);
static IOMMU_ENABLED: AtomicBool = AtomicBool::new(false);
static IOMMU_LEVELS: AtomicU8 = AtomicU8::new(0);
static IOMMU_MAPPED_PAGES: AtomicU64 = AtomicU64::new(0);
static IOMMU_IOTLB_FLUSHES: AtomicU64 = AtomicU64::new(0);
static IOMMU_DRIVER_DOMAINS: AtomicU64 = AtomicU64::new(0);
static IOMMU_IVRS_UNITS: AtomicU64 = AtomicU64::new(0);
static IOMMU_PASSTHROUGH_DEVS: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
struct DrhdState {
    active: bool,
    va: u64,
    iotlb_off: usize,
    root_phys: u64,
    shared_ctx_phys: u64,
    levels: u8,
    aw_code: u64,
    segment: u16,
    includes_all: bool,
}

impl DrhdState {
    const fn empty() -> Self {
        Self {
            active: false,
            va: 0,
            iotlb_off: 0,
            root_phys: 0,
            shared_ctx_phys: 0,
            levels: 0,
            aw_code: 0,
            segment: 0,
            includes_all: false,
        }
    }
}

#[derive(Clone, Copy)]
struct DriverDomain {
    in_use: bool,
    owner: u64,
    domain_id: u64,
    slpt_root_phys: u64,
    bound_devices: u32,
    mapped_pages: u64,
    reserved_pages: u64,
}

impl DriverDomain {
    const fn empty() -> Self {
        Self {
            in_use: false,
            owner: 0,
            domain_id: 0,
            slpt_root_phys: 0,
            bound_devices: 0,
            mapped_pages: 0,
            reserved_pages: 0,
        }
    }
}

#[derive(Clone, Copy)]
struct BusContextSlot {
    in_use: bool,
    bus: u8,
    ctx_phys: u64,
    /// Per-`devfn` assignment tag: `0` = host `DOMAIN_ID = 1`, `1..=16` = driver domain
    /// `slot + 1`, `0xFF` = VM passthrough domain.
    devfn_state: [u8; 256],
}

impl BusContextSlot {
    const fn empty() -> Self {
        Self {
            in_use: false,
            bus: 0,
            ctx_phys: 0,
            devfn_state: [DEVFN_HOST; 256],
        }
    }

    fn is_all_host(&self) -> bool {
        self.devfn_state.iter().all(|&tag| tag == DEVFN_HOST)
    }
}

struct IommuState {
    units: [DrhdState; MAX_DRHD_UNITS],
    active_units: usize,
    host_slpt_root_phys: u64,
    rmrrs: [RmrrRegion; MAX_RMRR_ENTRIES],
    rmrr_count: usize,
    driver_domains: [DriverDomain; MAX_DRIVER_DOMAINS],
    bus_contexts: [BusContextSlot; MAX_PER_BUS_CONTEXTS],
}

impl IommuState {
    const fn empty() -> Self {
        Self {
            units: [DrhdState::empty(); MAX_DRHD_UNITS],
            active_units: 0,
            host_slpt_root_phys: 0,
            rmrrs: [RmrrRegion::EMPTY; MAX_RMRR_ENTRIES],
            rmrr_count: 0,
            driver_domains: [DriverDomain::empty(); MAX_DRIVER_DOMAINS],
            bus_contexts: [BusContextSlot::empty(); MAX_PER_BUS_CONTEXTS],
        }
    }

    fn has_seg0(&self) -> bool {
        self.units[..self.active_units]
            .iter()
            .any(|u| u.active && u.segment == 0)
    }

    fn levels(&self) -> u8 {
        self.units[0].levels * u8::from(self.active_units > 0)
    }

    fn aw_code(&self) -> u64 {
        self.units[0].aw_code * u64::from(self.active_units > 0)
    }

    fn flush_all_iotlb(&self) {
        fence(Ordering::SeqCst);
        for unit in &self.units[..self.active_units] {
            if unit.active {
                let _ = flush_iotlb_global(unit.va, unit.iotlb_off);
            }
        }
    }

    fn flush_all_context_and_iotlb(&self) {
        fence(Ordering::SeqCst);
        for unit in &self.units[..self.active_units] {
            if unit.active {
                let _ = flush_context_global(unit.va);
                let _ = flush_iotlb_global(unit.va, unit.iotlb_off);
            }
        }
    }

    /// Updates the Root Table entry for PCIe `bus` on all active DRHD units covering
    /// segment 0 (or catch-all `INCLUDE_PCI_ALL` / all active units when no segment-0
    /// unit is present).
    fn set_bus_root_entry(&self, hhdm: u64, bus: u8, custom_ctx: Option<u64>) {
        let has_seg0 = self.has_seg0();
        let has_any_all = self.units[..self.active_units]
            .iter()
            .any(|u| u.active && u.includes_all);
        for unit in &self.units[..self.active_units] {
            if !unit.active
                || (has_seg0 && unit.segment != 0)
                || (!has_seg0 && has_any_all && !unit.includes_all)
            {
                continue;
            }
            let target_ctx = custom_ctx.unwrap_or(unit.shared_ctx_phys);
            write_table_u64(
                hhdm,
                unit.root_phys,
                usize::from(bus) * 2,
                (target_ctx & SLPT_ADDR_MASK) | 1,
            );
        }
    }

    fn find_driver_domain(&self, owner: u64) -> Option<usize> {
        self.driver_domains
            .iter()
            .position(|d| d.in_use && d.owner == owner)
    }

    fn get_or_create_driver_domain(
        &mut self,
        memory: &mut Memory,
        owner: u64,
    ) -> Result<(usize, bool), ()> {
        if let Some(idx) = self.find_driver_domain(owner) {
            return Ok((idx, false));
        }
        let idx = self
            .driver_domains
            .iter()
            .position(|d| !d.in_use)
            .ok_or(())?;
        let slpt_root_phys = alloc_table_frame(memory)?;
        self.driver_domains[idx] = DriverDomain {
            in_use: true,
            owner,
            domain_id: DRIVER_DOMAIN_BASE + (idx as u64),
            slpt_root_phys,
            bound_devices: 0,
            mapped_pages: 0,
            reserved_pages: 0,
        };
        IOMMU_DRIVER_DOMAINS.fetch_add(1, Ordering::Relaxed);
        Ok((idx, true))
    }

    /// Reclaims `driver_domains[idx]` if it has zero bound devices and zero mapped DMA
    /// pages, returning `(slpt_root, has_reserved_pages)` to free AFTER hardware flush.
    fn maybe_reclaim_driver_domain(&mut self, idx: usize) -> Option<(u64, bool)> {
        let dom = &mut self.driver_domains[idx];
        if dom.in_use && dom.bound_devices == 0 && dom.mapped_pages == 0 {
            let slpt = dom.slpt_root_phys;
            let has_reserved = dom.reserved_pages > 0;
            *dom = DriverDomain::empty();
            IOMMU_DRIVER_DOMAINS.fetch_sub(1, Ordering::Relaxed);
            Some((slpt, has_reserved))
        } else {
            None
        }
    }

    fn find_bus_context(&self, bus: u8) -> Option<usize> {
        self.bus_contexts
            .iter()
            .position(|slot| slot.in_use && slot.bus == bus)
    }

    fn get_or_create_bus_context(
        &mut self,
        memory: &mut Memory,
        hhdm: u64,
        bus: u8,
    ) -> Result<usize, ()> {
        if let Some(idx) = self.find_bus_context(bus) {
            return Ok(idx);
        }
        let idx = self
            .bus_contexts
            .iter()
            .position(|slot| !slot.in_use)
            .ok_or(())?;
        let new_ctx = alloc_table_frame(memory)?;
        fill_host_ctx_table(hhdm, new_ctx, self.host_slpt_root_phys, self.aw_code());
        self.bus_contexts[idx] = BusContextSlot {
            in_use: true,
            bus,
            ctx_phys: new_ctx,
            devfn_state: [DEVFN_HOST; 256],
        };
        self.set_bus_root_entry(hhdm, bus, Some(new_ctx));
        Ok(idx)
    }

    /// Releases any prior non-host ownership on `prev_tag` before reassigning `(bus, devfn)`,
    /// returning a driver `(slpt_root, has_reserved)` pair to free after invalidation if
    /// the prior driver domain became empty.
    fn release_devfn_tag(&mut self, prev_tag: u8) -> Option<(u64, bool)> {
        if prev_tag == DEVFN_VM {
            IOMMU_PASSTHROUGH_DEVS.fetch_sub(1, Ordering::Relaxed);
            None
        } else if prev_tag != DEVFN_HOST {
            let old_idx = usize::from(prev_tag - 1);
            if old_idx < MAX_DRIVER_DOMAINS && self.driver_domains[old_idx].in_use {
                self.driver_domains[old_idx].bound_devices =
                    self.driver_domains[old_idx].bound_devices.saturating_sub(1);
                return self.maybe_reclaim_driver_domain(old_idx);
            }
            None
        } else {
            None
        }
    }
}

/// Exclusive mutable VT-d state serialized by `IOMMU_LOCK`.
static mut IOMMU_STATE: IommuState = IommuState::empty();

/// Live status summary reported in `RUSTIC SMP` / `RUSTIC HARDWARE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IommuStatus {
    pub(crate) units: u64,
    pub(crate) active_units: u64,
    pub(crate) enabled: bool,
    pub(crate) levels: u8,
    pub(crate) mapped_pages: u64,
    pub(crate) iotlb_flushes: u64,
    pub(crate) driver_domains: u64,
    pub(crate) ivrs_units: u64,
}

struct IommuGuard;

impl Drop for IommuGuard {
    fn drop(&mut self) {
        IOMMU_LOCK.store(false, Ordering::Release);
    }
}

fn with_iommu_lock<R>(f: impl FnOnce(&mut IommuState) -> R) -> R {
    while IOMMU_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    let _guard = IommuGuard;
    // SAFETY: `IOMMU_LOCK` is held exclusively for the lifetime of `_guard`,
    // preventing any concurrent or re-entrant access to `IOMMU_STATE`.
    let state = unsafe { &mut *core::ptr::addr_of_mut!(IOMMU_STATE) };
    f(state)
}

fn devfn_of(device: u8, function: u8) -> usize {
    usize::from(((device & 0x1F) << 3) | (function & 0x07))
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
    // Client VT-d units (e.g. Alder Lake, `ECAP.C = 0`) walk these tables without
    // snooping CPU caches, so every update must reach RAM before invalidation.
    super::cache::flush_range(hhdm + table_phys + (index as u64) * 8, 8);
}

/// Allocates a zeroed VT-d table frame and writes the zeros back to RAM, so a
/// non-coherent page walker can never observe the frame's previous contents.
fn alloc_table_frame(memory: &mut Memory) -> Result<u64, ()> {
    let phys = memory.alloc_zeroed_frame().map_err(|_| ())?;
    super::cache::flush_range(memory.hhdm() + phys, PAGE_SIZE);
    Ok(phys)
}

fn write_ctx_entry(
    hhdm: u64,
    ctx_phys: u64,
    devfn: usize,
    slpt_root: u64,
    domain_id: u64,
    aw_code: u64,
) {
    // Clear Present first and publish it last so hardware never sees a torn entry.
    write_table_u64(hhdm, ctx_phys, devfn * 2, 0);
    write_table_u64(hhdm, ctx_phys, devfn * 2 + 1, (domain_id << 8) | aw_code);
    write_table_u64(hhdm, ctx_phys, devfn * 2, (slpt_root & SLPT_ADDR_MASK) | 1);
}

fn fill_host_ctx_table(hhdm: u64, ctx_phys: u64, host_slpt_root: u64, aw_code: u64) {
    for devfn in 0..256usize {
        write_ctx_entry(hhdm, ctx_phys, devfn, host_slpt_root, DOMAIN_ID, aw_code);
    }
    fence(Ordering::SeqCst);
}

fn set_gcmd_and_wait(va: u64, bit: u32) -> bool {
    let gsts = read32(va, GSTS_REG);
    write32(va, GCMD_REG, (gsts & GCMD_PRESERVE_MASK) | bit);
    for _ in 0..POLL_BUDGET {
        if read32(va, GSTS_REG) & bit != 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

fn table_is_empty(hhdm: u64, table_phys: u64) -> bool {
    (0..512).all(|idx| read_table_u64(hhdm, table_phys, idx) == 0)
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

fn program_drhd_unit(
    memory: &mut Memory,
    hhdm: u64,
    va: u64,
    iotlb_off: usize,
    host_slpt_root_phys: u64,
    aw_code: u64,
) -> Option<(u64, u64)> {
    let root_phys = alloc_table_frame(memory).ok()?;
    let Ok(shared_ctx_phys) = alloc_table_frame(memory) else {
        memory.free_frame(root_phys);
        return None;
    };

    // Populate all 256 bus slots in Root Table pointing to this unit's shared Context Table.
    let root_lo = (shared_ctx_phys & SLPT_ADDR_MASK) | 1;
    for bus in 0..256usize {
        write_table_u64(hhdm, root_phys, bus * 2, root_lo);
        write_table_u64(hhdm, root_phys, bus * 2 + 1, 0);
    }

    // Populate all 256 (device, function) slots in shared Context Table with TT = 00
    // (SLPT translated) and host DOMAIN_ID = 1 pointing to the host SLPT (with RMRRs).
    fill_host_ctx_table(hhdm, shared_ctx_phys, host_slpt_root_phys, aw_code);

    // Program RTADDR, assert SRTP, flush caches, and enable VT-d DMA Translation (TE = 1).
    write64(va, RTADDR_REG, root_phys & SLPT_ADDR_MASK);
    let enabled = set_gcmd_and_wait(va, GCMD_SRTP)
        && flush_context_global(va)
        && flush_iotlb_global(va, iotlb_off)
        && set_gcmd_and_wait(va, GCMD_TE);
    if !enabled {
        memory.free_frame(shared_ctx_phys);
        memory.free_frame(root_phys);
        return None;
    }

    Some((root_phys, shared_ctx_phys))
}

#[derive(Clone, Copy)]
struct ProbedDrhd {
    va: u64,
    iotlb_off: usize,
    sagaw: u64,
    segment: u16,
    includes_all: bool,
}

/// Initializes up to `MAX_DRHD_UNITS = 4` Intel VT-d DRHD units discovered in ACPI `DMAR`.
///
/// Allocates per-unit Root Tables, shared Context Tables, and the host default-deny
/// SLPT Root permanently at boot (prior to runtime frame-leak measurements), sets every
/// PCI device to Second-Level Translated mode (`TT = 00`, zero RAM mapped initially),
/// and enables hardware translation (`TE`) on every initialized DRHD unit.
pub(crate) fn initialize(memory: &mut Memory, dmar: &Dmar) -> IommuStatus {
    let unit_count = dmar.drhd_units.len() as u64;
    IOMMU_UNITS.store(unit_count, Ordering::Release);
    if unit_count == 0 {
        return status();
    }

    // Order candidates with segment-0 `INCLUDE_PCI_ALL` first, deduplicating MMIO bases.
    let mut ordered = [0usize; MAX_DRHD_UNITS];
    let mut ordered_len = 0usize;
    let mut seen_bases = [0u64; MAX_DRHD_UNITS];
    for pass in 0..2 {
        for (idx, unit) in dmar.drhd_units.iter().enumerate() {
            if ordered_len >= MAX_DRHD_UNITS {
                break;
            }
            let is_primary = unit.segment == 0 && unit.includes_all_pci();
            if (pass == 0 && !is_primary) || (pass == 1 && is_primary) {
                continue;
            }
            if unit.register_base == 0
                || !unit.register_base.is_multiple_of(PAGE_SIZE)
                || seen_bases[..ordered_len].contains(&unit.register_base)
            {
                continue;
            }
            seen_bases[ordered_len] = unit.register_base;
            ordered[ordered_len] = idx;
            ordered_len += 1;
        }
    }

    let mut probed = [ProbedDrhd {
        va: 0,
        iotlb_off: 0,
        sagaw: 0,
        segment: 0,
        includes_all: false,
    }; MAX_DRHD_UNITS];
    let mut probed_len = 0usize;

    for &idx in &ordered[..ordered_len] {
        let unit = &dmar.drhd_units[idx];
        let Ok(va) = memory.map_mmio(unit.register_base, 1) else {
            continue;
        };
        let ver = read32(va, VER_REG);
        if ver == 0 || ver == u32::MAX {
            continue;
        }
        let cap = read64(va, CAP_REG);
        let ecap = read64(va, ECAP_REG);
        let sagaw = (cap >> 8) & 0x1F;
        if sagaw & ((1 << 1) | (1 << 2)) == 0 {
            continue;
        }
        let iro = (((ecap >> 8) & 0x3FF) as usize) * 16;
        let iotlb_off = iro + 8;
        if iotlb_off + 8 > PAGE_SIZE as usize {
            continue;
        }
        probed[probed_len] = ProbedDrhd {
            va,
            iotlb_off,
            sagaw,
            segment: unit.segment,
            includes_all: unit.includes_all_pci(),
        };
        probed_len += 1;
    }

    if probed_len == 0 {
        return status();
    }

    // Choose a common SLPT walk depth across all probed DRHD units (preferring 39-bit
    // 3-level SAGAW bit 1, else 48-bit 4-level bit 2), falling back to unit 0's depth.
    let all_sagaw = probed[..probed_len]
        .iter()
        .fold(u64::MAX, |acc, u| acc & u.sagaw);
    let (levels, aw_code, sagaw_bit): (u8, u64, u64) = if all_sagaw & (1 << 1) != 0 {
        (3, 0b001, 1 << 1)
    } else if all_sagaw & (1 << 2) != 0 {
        (4, 0b010, 1 << 2)
    } else if probed[0].sagaw & (1 << 1) != 0 {
        (3, 0b001, 1 << 1)
    } else {
        (4, 0b010, 1 << 2)
    };

    let max_iova = 1u64 << (12 + u32::from(levels) * 9);
    let Ok((rmrrs, rmrr_count)) = plan_rmrr_regions(&dmar.rmrr_entries, max_iova) else {
        return status();
    };

    let Ok(host_slpt_root_phys) = alloc_table_frame(memory) else {
        return status();
    };
    let hhdm = memory.hhdm();

    // Identity-map ALL firmware RMRR ranges into the host SLPT BEFORE enabling GCMD_TE
    // on any DRHD unit; fail closed with zero leaked frames if any region fails to map
    // so real-silicon USB/IGD/BMC DMA never faults under translation.
    let mut mapped_any = false;
    for region in &rmrrs[..rmrr_count] {
        match map_range_in_slpt(
            memory,
            hhdm,
            host_slpt_root_phys,
            levels,
            region.base_page,
            region.pages,
        ) {
            Ok(added) => {
                if added > 0 {
                    mapped_any = true;
                }
            }
            Err(()) => {
                free_driver_slpt_root(memory, hhdm, host_slpt_root_phys, levels, mapped_any);
                return status();
            }
        }
    }
    fence(Ordering::SeqCst);

    let mut activated = [DrhdState::empty(); MAX_DRHD_UNITS];
    let mut active_count = 0usize;
    for cand in &probed[..probed_len] {
        if cand.sagaw & sagaw_bit == 0 {
            continue;
        }
        if let Some((root_phys, shared_ctx_phys)) = program_drhd_unit(
            memory,
            hhdm,
            cand.va,
            cand.iotlb_off,
            host_slpt_root_phys,
            aw_code,
        ) {
            activated[active_count] = DrhdState {
                active: true,
                va: cand.va,
                iotlb_off: cand.iotlb_off,
                root_phys,
                shared_ctx_phys,
                levels,
                aw_code,
                segment: cand.segment,
                includes_all: cand.includes_all,
            };
            active_count += 1;
        }
    }

    if active_count == 0 {
        free_driver_slpt_root(memory, hhdm, host_slpt_root_phys, levels, mapped_any);
        return status();
    }

    with_iommu_lock(|state| {
        state.units = activated;
        state.active_units = active_count;
        state.host_slpt_root_phys = host_slpt_root_phys;
        state.rmrrs = rmrrs;
        state.rmrr_count = rmrr_count;
    });

    IOMMU_ACTIVE_UNITS.store(active_count as u64, Ordering::Release);
    IOMMU_LEVELS.store(levels, Ordering::Release);
    IOMMU_ENABLED.store(true, Ordering::Release);
    status()
}

/// Initializes AMD-Vi (IOMMUv2) hardware units from ACPI `IVRS` when Intel VT-d is not
/// active, always recording the discovered IVHD unit count in telemetry.
pub(crate) fn init_amd_vi(memory: &mut Memory, ivrs: &Ivrs) -> IommuStatus {
    IOMMU_IVRS_UNITS.store(ivrs.ivhd_units.len() as u64, Ordering::Release);
    if IOMMU_ENABLED.load(Ordering::Acquire) {
        return status();
    }
    super::amd_vi::initialize(memory, ivrs)
}

/// Returns dedicated AMD-Vi status telemetry and its contiguous Device Table page count.
pub(crate) fn amd_vi_status() -> (IommuStatus, u64) {
    (super::amd_vi::status(), super::amd_vi::devtab_pages())
}

/// Returns current Intel VT-d & AMD-Vi IOMMU telemetry.
pub(crate) fn status() -> IommuStatus {
    if super::amd_vi::is_enabled() {
        return super::amd_vi::status();
    }
    IommuStatus {
        units: IOMMU_UNITS.load(Ordering::Acquire),
        active_units: IOMMU_ACTIVE_UNITS.load(Ordering::Acquire),
        enabled: IOMMU_ENABLED.load(Ordering::Acquire),
        levels: IOMMU_LEVELS.load(Ordering::Acquire),
        mapped_pages: IOMMU_MAPPED_PAGES.load(Ordering::Acquire),
        iotlb_flushes: IOMMU_IOTLB_FLUSHES.load(Ordering::Acquire),
        driver_domains: IOMMU_DRIVER_DOMAINS.load(Ordering::Acquire),
        ivrs_units: IOMMU_IVRS_UNITS.load(Ordering::Acquire),
    }
}

/// Maps `[phys_base, phys_base + pages * 4096)` identity-addressed (`R | W`) into
/// the host IOMMU page table (`DOMAIN_ID = 1`) and flushes IOTLB across all active units.
pub(crate) fn map_dma_range(memory: &mut Memory, phys_base: u64, pages: u64) -> Result<(), ()> {
    if super::amd_vi::is_enabled() {
        return super::amd_vi::map_dma_range(memory, phys_base, pages);
    }
    if !IOMMU_ENABLED.load(Ordering::Acquire) || pages == 0 {
        return Ok(());
    }
    let hhdm = memory.hhdm();
    with_iommu_lock(|state| {
        let levels = state.levels();
        let root_phys = state.host_slpt_root_phys;
        let res = map_range_in_slpt(memory, hhdm, root_phys, levels, phys_base, pages);
        state.flush_all_iotlb();
        res.map(|_| ())
    })
}

/// Unmaps `[phys_base, phys_base + pages * 4096)` from the host Intel VT-d SLPT
/// (`DOMAIN_ID = 1`), reclaims empty intermediate tables, and flushes IOTLB across
/// all active DRHD units.
pub(crate) fn unmap_dma_range(memory: &mut Memory, phys_base: u64, pages: u64) {
    if super::amd_vi::is_enabled() {
        super::amd_vi::unmap_dma_range(memory, phys_base, pages);
        return;
    }
    if !IOMMU_ENABLED.load(Ordering::Acquire) || pages == 0 {
        return;
    }
    let hhdm = memory.hhdm();
    with_iommu_lock(|state| {
        let _ = unmap_range_in_slpt(
            memory,
            hhdm,
            state.host_slpt_root_phys,
            state.levels(),
            phys_base,
            pages,
        );
        state.flush_all_iotlb();
    });
}

/// Binds PCIe `(bus, device, function)` strictly to `owner`'s dedicated Ring-3 driver
/// VT-d domain (`DOMAIN_ID 2..=17`) and private SLPT root, creating the domain and
/// per-bus Context Table copy on demand.
pub(crate) fn bind_owner_device(
    memory: &mut Memory,
    owner: u64,
    bus: u8,
    device: u8,
    function: u8,
) -> Result<(), ()> {
    if super::amd_vi::is_enabled() {
        return super::amd_vi::bind_owner_device(memory, owner, bus, device, function);
    }
    if !IOMMU_ENABLED.load(Ordering::Acquire) {
        return Ok(());
    }
    let hhdm = memory.hhdm();
    let devfn = devfn_of(device, function);

    with_iommu_lock(|state| {
        let (dom_idx, created_domain) = state.get_or_create_driver_domain(memory, owner)?;
        let levels = state.levels();
        let slpt_root = state.driver_domains[dom_idx].slpt_root_phys;
        let has_seg0 = state.has_seg0();

        // Identity-map all matching firmware RMRRs into this driver's isolated SLPT
        // BEFORE switching the PCIe device's Context Entry.
        let mut log = MappedRunLog::<MAX_RMRR_ENTRIES>::EMPTY;
        let prep = (|| -> Result<usize, ()> {
            for i in 0..state.rmrr_count {
                let r = state.rmrrs[i];
                if (has_seg0 && r.segment != 0) || !r.applies_to(bus, device, function) {
                    continue;
                }
                map_rmrr_in_slpt(memory, hhdm, slpt_root, levels, r, &mut log)?;
            }
            fence(Ordering::SeqCst);
            state.get_or_create_bus_context(memory, hhdm, bus)
        })();
        let bus_idx = match prep {
            Ok(idx) => {
                state.driver_domains[dom_idx].reserved_pages = state.driver_domains[dom_idx]
                    .reserved_pages
                    .saturating_add(log.total_pages());
                idx
            }
            Err(()) => {
                let total_added = log.total_pages();
                if created_domain {
                    if let Some((slpt, _)) = state.maybe_reclaim_driver_domain(dom_idx) {
                        free_driver_slpt_root(memory, hhdm, slpt, levels, total_added > 0);
                    }
                } else if total_added > 0 {
                    let mut removed = 0u64;
                    for &(base, pages) in log.runs().iter().rev() {
                        removed = removed.saturating_add(unmap_range_in_slpt(
                            memory, hhdm, slpt_root, levels, base, pages,
                        ));
                    }
                    let leftover = total_added.saturating_sub(removed);
                    state.driver_domains[dom_idx].reserved_pages = state.driver_domains[dom_idx]
                        .reserved_pages
                        .saturating_add(leftover);
                    state.flush_all_iotlb();
                }
                return Err(());
            }
        };

        let tag = (dom_idx as u8) + 1;
        let prev_tag = state.bus_contexts[bus_idx].devfn_state[devfn];
        let mut freed_old_slpt = None;
        if prev_tag != tag {
            freed_old_slpt = state.release_devfn_tag(prev_tag);
            state.bus_contexts[bus_idx].devfn_state[devfn] = tag;
            state.driver_domains[dom_idx].bound_devices = state.driver_domains[dom_idx]
                .bound_devices
                .saturating_add(1);
        }

        let ctx_phys = state.bus_contexts[bus_idx].ctx_phys;
        let domain_id = state.driver_domains[dom_idx].domain_id;
        write_ctx_entry(hhdm, ctx_phys, devfn, slpt_root, domain_id, state.aw_code());

        state.flush_all_context_and_iotlb();
        if let Some((old_slpt, has_res)) = freed_old_slpt {
            free_driver_slpt_root(memory, hhdm, old_slpt, levels, has_res);
        }
        Ok(())
    })
}

/// Maps `[phys_base, phys_base + pages * 4096)` exclusively into `owner`'s private
/// Ring-3 driver VT-d SLPT (creating the domain lazily if `dma_alloc` precedes
/// `pci_find`), flushing IOTLB across all active DRHD units.
pub(crate) fn map_owner_dma_range(
    memory: &mut Memory,
    owner: u64,
    phys_base: u64,
    pages: u64,
) -> Result<(), ()> {
    if super::amd_vi::is_enabled() {
        return super::amd_vi::map_owner_dma_range(memory, owner, phys_base, pages);
    }
    if !IOMMU_ENABLED.load(Ordering::Acquire) || pages == 0 {
        return Ok(());
    }
    let hhdm = memory.hhdm();

    with_iommu_lock(|state| {
        let levels = state.levels();
        let (dom_idx, _) = state.get_or_create_driver_domain(memory, owner)?;
        let root_phys = state.driver_domains[dom_idx].slpt_root_phys;

        match map_range_in_slpt(memory, hhdm, root_phys, levels, phys_base, pages) {
            Ok(newly_added) => {
                state.driver_domains[dom_idx].mapped_pages = state.driver_domains[dom_idx]
                    .mapped_pages
                    .saturating_add(newly_added);
                state.flush_all_iotlb();
                Ok(())
            }
            Err(()) => {
                let freed_slpt = state.maybe_reclaim_driver_domain(dom_idx);
                state.flush_all_iotlb();
                if let Some((slpt, has_res)) = freed_slpt {
                    free_driver_slpt_root(memory, hhdm, slpt, levels, has_res);
                }
                Err(())
            }
        }
    })
}

/// Unmaps `[phys_base, phys_base + pages * 4096)` from `owner`'s private Ring-3 driver
/// VT-d SLPT, reclaiming empty intermediate tables and freeing `owner`'s SLPT root if
/// no bound devices or mapped DMA pages remain.
pub(crate) fn unmap_owner_dma_range(memory: &mut Memory, owner: u64, phys_base: u64, pages: u64) {
    if super::amd_vi::is_enabled() {
        super::amd_vi::unmap_owner_dma_range(memory, owner, phys_base, pages);
        return;
    }
    if !IOMMU_ENABLED.load(Ordering::Acquire) || pages == 0 {
        return;
    }
    let hhdm = memory.hhdm();

    with_iommu_lock(|state| {
        let Some(dom_idx) = state.find_driver_domain(owner) else {
            return;
        };
        let levels = state.levels();
        let root_phys = state.driver_domains[dom_idx].slpt_root_phys;
        let removed = unmap_range_in_slpt(memory, hhdm, root_phys, levels, phys_base, pages);
        state.driver_domains[dom_idx].mapped_pages = state.driver_domains[dom_idx]
            .mapped_pages
            .saturating_sub(removed);
        let freed_slpt = state.maybe_reclaim_driver_domain(dom_idx);
        state.flush_all_iotlb();
        if let Some((slpt, has_res)) = freed_slpt {
            free_driver_slpt_root(memory, hhdm, slpt, levels, has_res);
        }
    });
}

/// Unbinds PCIe `(bus, device, function)` from `owner`'s Ring-3 driver VT-d domain back
/// to the host default-deny domain (`DOMAIN_ID = 1`), reclaiming the per-bus Context
/// Table when unused and freeing `owner`'s SLPT root when both bound devices and mapped
/// DMA pages reach zero.
pub(crate) fn unbind_owner_device(
    memory: &mut Memory,
    owner: u64,
    bus: u8,
    device: u8,
    function: u8,
) {
    if super::amd_vi::is_enabled() {
        super::amd_vi::unbind_owner_device(memory, owner, bus, device, function);
        return;
    }
    if !IOMMU_ENABLED.load(Ordering::Acquire) {
        return;
    }
    let hhdm = memory.hhdm();
    let devfn = devfn_of(device, function);

    with_iommu_lock(|state| {
        let Some(dom_idx) = state.find_driver_domain(owner) else {
            return;
        };
        let expected_tag = (dom_idx as u8) + 1;
        let mut freed_ctx = None;
        let mut did_unbind = false;

        if let Some(bus_idx) = state.find_bus_context(bus)
            && state.bus_contexts[bus_idx].devfn_state[devfn] == expected_tag
        {
            let ctx_phys = state.bus_contexts[bus_idx].ctx_phys;
            write_ctx_entry(
                hhdm,
                ctx_phys,
                devfn,
                state.host_slpt_root_phys,
                DOMAIN_ID,
                state.aw_code(),
            );
            state.bus_contexts[bus_idx].devfn_state[devfn] = DEVFN_HOST;
            state.driver_domains[dom_idx].bound_devices = state.driver_domains[dom_idx]
                .bound_devices
                .saturating_sub(1);
            did_unbind = true;

            if state.bus_contexts[bus_idx].is_all_host() {
                state.set_bus_root_entry(hhdm, bus, None);
                freed_ctx = Some(ctx_phys);
                state.bus_contexts[bus_idx] = BusContextSlot::empty();
            }
        }

        let levels = state.levels();
        let freed_slpt = state.maybe_reclaim_driver_domain(dom_idx);
        if did_unbind {
            state.flush_all_context_and_iotlb();
        } else if freed_slpt.is_some() {
            state.flush_all_iotlb();
        }
        if let Some(ctx_phys) = freed_ctx {
            memory.free_frame(ctx_phys);
        }
        if let Some((slpt_phys, has_res)) = freed_slpt {
            free_driver_slpt_root(memory, hhdm, slpt_phys, levels, has_res);
        }
    });
}

/// Guarantees complete teardown of `owner`'s Ring-3 driver VT-d domain on process exit,
/// defensively unbinding any remaining devices, freeing any remaining SLPT frames, and
/// releasing `owner`'s private SLPT root frame with zero frame leaks.
pub(crate) fn release_owner_domain(memory: &mut Memory, owner: u64) {
    if super::amd_vi::is_enabled() {
        super::amd_vi::release_owner_domain(memory, owner);
        return;
    }
    if !IOMMU_ENABLED.load(Ordering::Acquire) {
        return;
    }
    let hhdm = memory.hhdm();

    with_iommu_lock(|state| {
        let Some(dom_idx) = state.find_driver_domain(owner) else {
            return;
        };
        let expected_tag = (dom_idx as u8) + 1;
        let host_root = state.host_slpt_root_phys;
        let aw_code = state.aw_code();

        let mut freed_ctxs = [0u64; MAX_PER_BUS_CONTEXTS];
        let mut freed_ctx_count = 0usize;

        for bus_idx in 0..MAX_PER_BUS_CONTEXTS {
            if !state.bus_contexts[bus_idx].in_use {
                continue;
            }
            let ctx_phys = state.bus_contexts[bus_idx].ctx_phys;
            let bus = state.bus_contexts[bus_idx].bus;
            let mut touched = false;
            for devfn in 0..256usize {
                if state.bus_contexts[bus_idx].devfn_state[devfn] == expected_tag {
                    write_ctx_entry(hhdm, ctx_phys, devfn, host_root, DOMAIN_ID, aw_code);
                    state.bus_contexts[bus_idx].devfn_state[devfn] = DEVFN_HOST;
                    touched = true;
                }
            }
            if touched && state.bus_contexts[bus_idx].is_all_host() {
                state.set_bus_root_entry(hhdm, bus, None);
                freed_ctxs[freed_ctx_count] = ctx_phys;
                freed_ctx_count += 1;
                state.bus_contexts[bus_idx] = BusContextSlot::empty();
            }
        }

        let levels = state.levels();
        let dom = state.driver_domains[dom_idx];
        state.driver_domains[dom_idx] = DriverDomain::empty();
        IOMMU_DRIVER_DOMAINS.fetch_sub(1, Ordering::Relaxed);

        state.flush_all_context_and_iotlb();
        for &ctx_phys in &freed_ctxs[..freed_ctx_count] {
            memory.free_frame(ctx_phys);
        }
        let has_children = dom.mapped_pages > 0 || dom.reserved_pages > 0;
        free_driver_slpt_root(memory, hhdm, dom.slpt_root_phys, levels, has_children);
    });
}

/// Assigns a single PCIe `(bus, device, function)` strictly to an isolated Driver-Domain VM's
/// Second-Level Page Table (`ept_root_phys`) under distinct VT-d domain ID
/// (`vm_domain_id + VM_DOMAIN_OFFSET`, guaranteed disjoint from host `1` and driver
/// domains `2..=17`).
pub(crate) fn assign_device_to_vm_domain(
    memory: &mut Memory,
    bus: u8,
    device: u8,
    function: u8,
    vm_domain_id: u64,
    ept_root_phys: u64,
) -> Result<(), ()> {
    if super::amd_vi::is_enabled() {
        return super::amd_vi::assign_device_to_vm_domain(
            memory,
            bus,
            device,
            function,
            vm_domain_id,
            ept_root_phys,
        );
    }
    if !IOMMU_ENABLED.load(Ordering::Acquire) || vm_domain_id <= DOMAIN_ID {
        return Err(());
    }
    let hw_domain_id = vm_domain_id.saturating_add(VM_DOMAIN_OFFSET);
    let hhdm = memory.hhdm();
    let devfn = devfn_of(device, function);

    with_iommu_lock(|state| {
        // 4-level VT-d shares EPT PML4 directly; 3-level (39-bit) VT-d uses EPT PML4[0] (PDPT).
        let (vm_slpt_phys, aw_code) = if state.levels() == 4 {
            (ept_root_phys & SLPT_ADDR_MASK, 0b010u64)
        } else if state.levels() == 3 {
            let pml4e0 = read_table_u64(hhdm, ept_root_phys, 0);
            if pml4e0 & SLPT_RW == 0 {
                return Err(());
            }
            (pml4e0 & SLPT_ADDR_MASK, 0b001u64)
        } else {
            return Err(());
        };

        let bus_idx = state.get_or_create_bus_context(memory, hhdm, bus)?;
        let prev_tag = state.bus_contexts[bus_idx].devfn_state[devfn];
        let mut freed_driver_slpt = None;
        if prev_tag != DEVFN_VM {
            freed_driver_slpt = state.release_devfn_tag(prev_tag);
            state.bus_contexts[bus_idx].devfn_state[devfn] = DEVFN_VM;
            IOMMU_PASSTHROUGH_DEVS.fetch_add(1, Ordering::Relaxed);
        }

        let ctx_phys = state.bus_contexts[bus_idx].ctx_phys;
        write_ctx_entry(hhdm, ctx_phys, devfn, vm_slpt_phys, hw_domain_id, aw_code);

        let levels = state.levels();
        state.flush_all_context_and_iotlb();
        if let Some((slpt_phys, has_res)) = freed_driver_slpt {
            free_driver_slpt_root(memory, hhdm, slpt_phys, levels, has_res);
        }
        Ok(())
    })
}

/// Invalidates Intel VT-d IOTLBs after updating a VM's shared EPT tables.
pub(crate) fn flush_vm_iotlb() {
    if !IOMMU_ENABLED.load(Ordering::Acquire) {
        return;
    }
    with_iommu_lock(|state| state.flush_all_iotlb());
}

/// Synchronizes active IOMMU translations for a VM domain after `VM_MAP_EPT`.
pub(crate) fn sync_vm_domain(
    memory: &mut Memory,
    vm_domain_id: u64,
    ept_root_phys: u64,
) -> Result<(), ()> {
    if super::amd_vi::is_enabled() {
        return super::amd_vi::sync_vm_domain(memory, vm_domain_id, ept_root_phys);
    }
    flush_vm_iotlb();
    Ok(())
}

/// Detaches a passthrough PCIe `(bus, device, function)` back to the host default-deny
/// VT-d domain (`DOMAIN_ID = 1`), reclaiming the per-bus Context Table frame when unused.
pub(crate) fn detach_device_to_host_domain(memory: &mut Memory, bus: u8, device: u8, function: u8) {
    if super::amd_vi::is_enabled() {
        super::amd_vi::detach_device_to_host_domain(memory, bus, device, function);
        return;
    }
    if !IOMMU_ENABLED.load(Ordering::Acquire) {
        return;
    }
    let hhdm = memory.hhdm();
    let devfn = devfn_of(device, function);

    with_iommu_lock(|state| {
        let mut freed_ctx = None;
        let mut freed_driver_slpt = None;
        if let Some(bus_idx) = state.find_bus_context(bus) {
            let prev_tag = state.bus_contexts[bus_idx].devfn_state[devfn];
            if prev_tag != DEVFN_HOST {
                let ctx_phys = state.bus_contexts[bus_idx].ctx_phys;
                write_ctx_entry(
                    hhdm,
                    ctx_phys,
                    devfn,
                    state.host_slpt_root_phys,
                    DOMAIN_ID,
                    state.aw_code(),
                );
                state.bus_contexts[bus_idx].devfn_state[devfn] = DEVFN_HOST;
                freed_driver_slpt = state.release_devfn_tag(prev_tag);
                if state.bus_contexts[bus_idx].is_all_host() {
                    state.set_bus_root_entry(hhdm, bus, None);
                    freed_ctx = Some(ctx_phys);
                    state.bus_contexts[bus_idx] = BusContextSlot::empty();
                }
            }
        }
        let levels = state.levels();
        state.flush_all_context_and_iotlb();
        if let Some(ctx_phys) = freed_ctx {
            memory.free_frame(ctx_phys);
        }
        if let Some((slpt_phys, has_res)) = freed_driver_slpt {
            free_driver_slpt_root(memory, hhdm, slpt_phys, levels, has_res);
        }
    });
}

fn free_driver_slpt_root(
    memory: &mut Memory,
    hhdm: u64,
    root_phys: u64,
    levels: u8,
    free_children: bool,
) {
    if free_children {
        let leftover = free_slpt_children(memory, hhdm, root_phys, levels);
        if leftover > 0 {
            IOMMU_MAPPED_PAGES.fetch_sub(leftover, Ordering::Relaxed);
        }
    }
    memory.free_frame(root_phys);
}

fn map_rmrr_in_slpt(
    memory: &mut Memory,
    hhdm: u64,
    root_phys: u64,
    levels: u8,
    region: RmrrRegion,
    log: &mut MappedRunLog<MAX_RMRR_ENTRIES>,
) -> Result<(), ()> {
    for idx in 0..region.pages {
        let addr = region.base_page + idx * PAGE_SIZE;
        if map_single_page(memory, hhdm, root_phys, levels, addr)? {
            log.record_page(addr);
        }
    }
    Ok(())
}

fn map_range_in_slpt(
    memory: &mut Memory,
    hhdm: u64,
    root_phys: u64,
    levels: u8,
    phys_base: u64,
    pages: u64,
) -> Result<u64, ()> {
    let (mut mapped, mut newly_added) = (0u64, 0u64);
    while mapped < pages {
        match map_single_page(
            memory,
            hhdm,
            root_phys,
            levels,
            phys_base + mapped * PAGE_SIZE,
        ) {
            Ok(added) => {
                newly_added += u64::from(added);
                mapped += 1;
            }
            Err(()) => {
                let _ = unmap_range_in_slpt(memory, hhdm, root_phys, levels, phys_base, mapped);
                return Err(());
            }
        }
    }
    Ok(newly_added)
}

fn unmap_range_in_slpt(
    memory: &mut Memory,
    hhdm: u64,
    root_phys: u64,
    levels: u8,
    phys_base: u64,
    pages: u64,
) -> u64 {
    let mut removed = 0u64;
    for idx in 0..pages {
        removed += u64::from(unmap_single_page(
            memory,
            hhdm,
            root_phys,
            levels,
            phys_base + idx * PAGE_SIZE,
        ));
    }
    removed
}

fn slpt_index(addr: u64, level: u8) -> usize {
    let shift = 12 + u32::from(level - 1) * 9;
    ((addr >> shift) & 0x1FF) as usize
}

/// Maps one 4 KiB page identity-addressed into `root_phys`, rolling back any newly
/// allocated intermediate tables on frame exhaustion. Returns `Ok(true)` if a new leaf
/// mapping was installed, `Ok(false)` if it was already present.
fn map_single_page(
    memory: &mut Memory,
    hhdm: u64,
    root_phys: u64,
    levels: u8,
    addr: u64,
) -> Result<bool, ()> {
    let mut created = [(0u64, 0usize, 0u64); 3];
    let mut created_len = 0usize;
    let mut table_phys = root_phys;
    let mut lvl = levels;

    while lvl > 1 {
        let idx = slpt_index(addr, lvl);
        let entry = read_table_u64(hhdm, table_phys, idx);
        let next_phys = if entry & SLPT_RW != 0 {
            entry & SLPT_ADDR_MASK
        } else {
            let Ok(new_frame) = alloc_table_frame(memory) else {
                for &(parent, p_idx, child) in created[..created_len].iter().rev() {
                    write_table_u64(hhdm, parent, p_idx, 0);
                    memory.free_frame(child);
                }
                return Err(());
            };
            write_table_u64(
                hhdm,
                table_phys,
                idx,
                (new_frame & SLPT_ADDR_MASK) | SLPT_RW,
            );
            created[created_len] = (table_phys, idx, new_frame);
            created_len += 1;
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
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Unmaps one 4 KiB page from `root_phys` and reclaims empty intermediate tables upward
/// (never freeing `root_phys`). Returns `true` if a present leaf mapping was removed.
fn unmap_single_page(
    memory: &mut Memory,
    hhdm: u64,
    root_phys: u64,
    levels: u8,
    addr: u64,
) -> bool {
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
            return false;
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
    true
}

/// Recursively frees all child SLPT intermediate tables below `table_phys` (bounded depth
/// `1..=4`, never freeing `table_phys` itself or leaf data frames) and returns the count
/// of cleared leaf mappings.
fn free_slpt_children(memory: &mut Memory, hhdm: u64, table_phys: u64, level: u8) -> u64 {
    debug_assert!((1..=4).contains(&level));
    let mut cleared_leaves = 0u64;
    for idx in 0..512 {
        let entry = read_table_u64(hhdm, table_phys, idx);
        if entry & SLPT_RW == 0 {
            continue;
        }
        if level == 1 {
            write_table_u64(hhdm, table_phys, idx, 0);
            cleared_leaves += 1;
        } else {
            let child_phys = entry & SLPT_ADDR_MASK;
            cleared_leaves += free_slpt_children(memory, hhdm, child_phys, level - 1);
            write_table_u64(hhdm, table_phys, idx, 0);
            memory.free_frame(child_phys);
        }
    }
    cleared_leaves
}
