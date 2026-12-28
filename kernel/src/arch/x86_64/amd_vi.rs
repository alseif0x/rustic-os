// SPDX-License-Identifier: Apache-2.0
//! AMD-Vi (IOMMUv2) hardware DMA isolation (`ACPI IVRS` + Multi-IVHD + 4-Level I/O Page Tables).
//!
//! Initializes up to `MAX_IVHD_UNITS = 4` deduplicated AMD-Vi units (`IVHD` `0x10`/`0x11`/`0x40`).
//! Each unit runs a contiguous Device Table (`DEV_TAB_BASE`) -> 4-level 48-bit v1 I/O Page
//! Table (`Mode = 4`, never pass-through), a 4 KiB Command Buffer (`ComLen = 0x8`), a 4 KiB
//! Event Log (`EventLen = 0x8`), and synchronous `COMPLETION_WAIT` writeback:
//! - `DOMAIN_ID = 1`: Host default-deny domain (initially ZERO RAM mapped).
//! - `DOMAIN_ID = 2..=17`: Per-driver isolated domains (`MAX_DRIVER_DOMAINS = 16`).
//! - `DOMAIN_ID >= 34` (`vm_domain_id + 32`): Isolated VM passthrough domains (`MAX_VM_DOMAINS = 8`).
//!
//! Zero-frame-leak invariant: unmaps reclaim empty L3/L2/L1 tables upward, and driver/VM
//! domain roots are freed only AFTER hardware `INVALIDATE_DEVTAB_ENTRY` + `INVALIDATE_IOMMU_PAGES`
//! + `COMPLETION_WAIT` synchronization completes.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering, fence};
use rustic_kernel::{
    acpi::{
        IVRS_TYPE_IVHD_11, IVRS_TYPE_IVHD_40, IvmdRegion, Ivrs, MAX_IVMD_ENTRIES, MappedRunLog,
        plan_ivmd_regions,
    },
    memory::PAGE_SIZE,
};

use super::iommu::IommuStatus;
use super::memory::{DmaRegion, Memory};

const MAX_IVHD_UNITS: usize = 4;
const MAX_DRIVER_DOMAINS: usize = 16;
const MAX_VM_DOMAINS: usize = 8;
const MAX_IOVA_4LEVEL: u64 = 1u64 << 48;
const HOST_DOMAIN_ID: u16 = 1;
const DRIVER_DOMAIN_BASE: u16 = 2;
const VM_DOMAIN_OFFSET: u64 = 32;

const AMD_VI_MMIO_PAGES: u64 = (Ivrs::MMIO_SIZE as u64) / PAGE_SIZE;
const DEVTAB_CHUNK_PAGES: usize = 4;
const DEVTAB_MAX_CHUNKS: usize = 8; // up to 32 contiguous pages = 4,096 DTEs (buses 0..=15)
const DTES_PER_PAGE: usize = (PAGE_SIZE as usize) / 32;
const MAX_TRACKED_DEVIDS: usize = DEVTAB_CHUNK_PAGES * DEVTAB_MAX_CHUNKS * DTES_PER_PAGE;
const CMD_BUF_BYTES: u32 = PAGE_SIZE as u32;
const CMD_PTR_MASK: u64 = 0x0007_FFF0;

const TAG_HOST: u8 = 0;
const TAG_DRIVER_BASE: u8 = 1;
const TAG_VM_BASE: u8 = 0x80;
const POLL_BUDGET: usize = 1_000_000;

static AMD_VI_LOCK: AtomicBool = AtomicBool::new(false);
static AMD_VI_UNITS: AtomicU64 = AtomicU64::new(0);
static AMD_VI_ACTIVE_UNITS: AtomicU64 = AtomicU64::new(0);
static AMD_VI_ENABLED: AtomicBool = AtomicBool::new(false);
static AMD_VI_MAPPED_PAGES: AtomicU64 = AtomicU64::new(0);
static AMD_VI_IOTLB_FLUSHES: AtomicU64 = AtomicU64::new(0);
static AMD_VI_DRIVER_DOMAINS: AtomicU64 = AtomicU64::new(0);
static AMD_VI_IVRS_UNITS: AtomicU64 = AtomicU64::new(0);
static AMD_VI_DEVTAB_PAGES: AtomicU64 = AtomicU64::new(0);
static AMD_VI_PASSTHROUGH_DEVS: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
struct IvhdState {
    active: bool,
    va: u64,
    segment: u16,
    devtab_phys: u64,
    devtab_pages: usize,
    devtab_entries: usize,
    cmd_buf_phys: u64,
    comp_phys: u64,
    cmd_tail: u32,
    comp_seq: u64,
}

impl IvhdState {
    const EMPTY: Self = Self {
        active: false,
        va: 0,
        segment: 0,
        devtab_phys: 0,
        devtab_pages: 0,
        devtab_entries: 0,
        cmd_buf_phys: 0,
        comp_phys: 0,
        cmd_tail: 0,
        comp_seq: 0,
    };

    fn matches(&self, seg0_only: bool) -> bool {
        self.active && (!seg0_only || self.segment == 0)
    }

    fn write_dte(&self, hhdm: u64, devid: usize, pt_root_phys: u64, domain_id: u16) {
        debug_assert!(devid < self.devtab_entries);
        let dte = Ivrs::encode_dte(pt_root_phys, domain_id);
        let base = self.devtab_phys + (devid as u64) * 32;
        // Write words 3..1 before word 0 (V|TV|Mode=4|RootPtr|IR|IW) so hardware never
        // observes a new root pointer paired with a stale DomainID.
        write_phys_u64(hhdm, base + 24, dte[3]);
        write_phys_u64(hhdm, base + 16, dte[2]);
        write_phys_u64(hhdm, base + 8, dte[1]);
        fence(Ordering::SeqCst);
        write_phys_u64(hhdm, base, dte[0]);
        fence(Ordering::SeqCst);
    }

    fn enqueue_cmd(&mut self, hhdm: u64, cmd: [u64; 2]) -> bool {
        let next = (self.cmd_tail + 16) & (CMD_BUF_BYTES - 1);
        let mut ready = false;
        for _ in 0..POLL_BUDGET {
            let head = ((read64(self.va, Ivrs::MMIO_CMD_BUF_HEAD) & CMD_PTR_MASK) as u32)
                & (CMD_BUF_BYTES - 1);
            if next != head {
                ready = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !ready {
            return false;
        }
        let slot = self.cmd_buf_phys + u64::from(self.cmd_tail);
        write_phys_u64(hhdm, slot, cmd[0]);
        write_phys_u64(hhdm, slot + 8, cmd[1]);
        self.cmd_tail = next;
        true
    }

    fn ring_and_wait(&mut self, hhdm: u64) -> bool {
        self.comp_seq = self.comp_seq.wrapping_add(1).max(1);
        let target = self.comp_seq;
        if !self.enqueue_cmd(
            hhdm,
            Ivrs::encode_cmd_completion_wait(self.comp_phys, target),
        ) {
            return false;
        }
        fence(Ordering::SeqCst);
        write64(self.va, Ivrs::MMIO_CMD_BUF_TAIL, u64::from(self.cmd_tail));
        for _ in 0..POLL_BUDGET {
            if read_phys_u64(hhdm, self.comp_phys) == target {
                fence(Ordering::SeqCst);
                AMD_VI_IOTLB_FLUSHES.fetch_add(1, Ordering::Relaxed);
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    fn invalidate_dte_and_domains(
        &mut self,
        hhdm: u64,
        devid: u16,
        dom_a: u16,
        dom_b: Option<u16>,
    ) -> bool {
        let ok = self.enqueue_cmd(hhdm, Ivrs::encode_cmd_inval_devtab_entry(devid))
            && self.enqueue_cmd(hhdm, Ivrs::encode_cmd_inval_domain_all(dom_a))
            && match dom_b {
                Some(b) if b != dom_a => {
                    self.enqueue_cmd(hhdm, Ivrs::encode_cmd_inval_domain_all(b))
                }
                _ => true,
            };
        ok && self.ring_and_wait(hhdm)
    }
}

#[derive(Clone, Copy)]
struct DriverDomain {
    in_use: bool,
    owner: u64,
    domain_id: u16,
    pt_root_phys: u64,
    bound_devices: u32,
    mapped_pages: u64,
    reserved_pages: u64,
}

impl DriverDomain {
    const EMPTY: Self = Self {
        in_use: false,
        owner: 0,
        domain_id: 0,
        pt_root_phys: 0,
        bound_devices: 0,
        mapped_pages: 0,
        reserved_pages: 0,
    };
}

#[derive(Clone, Copy)]
struct VmDomain {
    in_use: bool,
    hw_domain_id: u16,
    source_root_phys: u64,
    io_pt_root_phys: u64,
    bound_devices: u32,
}

impl VmDomain {
    const EMPTY: Self = Self {
        in_use: false,
        hw_domain_id: 0,
        source_root_phys: 0,
        io_pt_root_phys: 0,
        bound_devices: 0,
    };
}

struct AmdViState {
    units: [IvhdState; MAX_IVHD_UNITS],
    active_units: usize,
    host_pt_root_phys: u64,
    ivmd_regions: [IvmdRegion; MAX_IVMD_ENTRIES],
    ivmd_count: usize,
    driver_domains: [DriverDomain; MAX_DRIVER_DOMAINS],
    vm_domains: [VmDomain; MAX_VM_DOMAINS],
    devid_tag: [u8; MAX_TRACKED_DEVIDS],
}

impl AmdViState {
    const EMPTY: Self = Self {
        units: [IvhdState::EMPTY; MAX_IVHD_UNITS],
        active_units: 0,
        host_pt_root_phys: 0,
        ivmd_regions: [IvmdRegion::EMPTY; MAX_IVMD_ENTRIES],
        ivmd_count: 0,
        driver_domains: [DriverDomain::EMPTY; MAX_DRIVER_DOMAINS],
        vm_domains: [VmDomain::EMPTY; MAX_VM_DOMAINS],
        devid_tag: [TAG_HOST; MAX_TRACKED_DEVIDS],
    };

    fn has_seg0(&self) -> bool {
        self.units[..self.active_units]
            .iter()
            .any(|u| u.active && u.segment == 0)
    }

    fn devid_in_bounds(&self, devid: usize) -> bool {
        if devid >= MAX_TRACKED_DEVIDS || self.active_units == 0 {
            return false;
        }
        let seg0 = self.has_seg0();
        let mut matched = false;
        for u in &self.units[..self.active_units] {
            if u.matches(seg0) {
                if devid >= u.devtab_entries {
                    return false;
                }
                matched = true;
            }
        }
        matched
    }

    fn write_dte_targets(&self, hhdm: u64, devid: usize, root: u64, dom_id: u16) {
        let seg0 = self.has_seg0();
        for u in &self.units[..self.active_units] {
            if u.matches(seg0) && devid < u.devtab_entries {
                u.write_dte(hhdm, devid, root, dom_id);
            }
        }
    }

    fn flush_domain_pages(&mut self, hhdm: u64, dom_id: u16) {
        fence(Ordering::SeqCst);
        let cmd = Ivrs::encode_cmd_inval_domain_all(dom_id);
        for u in &mut self.units[..self.active_units] {
            if u.active && u.enqueue_cmd(hhdm, cmd) {
                let _ = u.ring_and_wait(hhdm);
            }
        }
    }

    fn flush_dte_and_domains(&mut self, hhdm: u64, devid: u16, dom_a: u16, dom_b: Option<u16>) {
        fence(Ordering::SeqCst);
        let seg0 = self.has_seg0();
        for u in &mut self.units[..self.active_units] {
            if u.matches(seg0) {
                let _ = u.invalidate_dte_and_domains(hhdm, devid, dom_a, dom_b);
            }
        }
    }

    fn find_driver_domain(&self, owner: u64) -> Option<usize> {
        self.driver_domains
            .iter()
            .position(|d| d.in_use && d.owner == owner)
    }

    fn get_or_create_driver_domain(
        &mut self,
        mem: &mut Memory,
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
        let pt_root_phys = mem.alloc_zeroed_frame().map_err(|_| ())?;
        self.driver_domains[idx] = DriverDomain {
            in_use: true,
            owner,
            domain_id: DRIVER_DOMAIN_BASE + (idx as u16),
            pt_root_phys,
            bound_devices: 0,
            mapped_pages: 0,
            reserved_pages: 0,
        };
        AMD_VI_DRIVER_DOMAINS.fetch_add(1, Ordering::Relaxed);
        Ok((idx, true))
    }

    fn maybe_reclaim_driver_domain(&mut self, idx: usize) -> Option<(u64, bool)> {
        let dom = &mut self.driver_domains[idx];
        if dom.in_use && dom.bound_devices == 0 && dom.mapped_pages == 0 {
            let root = dom.pt_root_phys;
            let has_reserved = dom.reserved_pages > 0;
            *dom = DriverDomain::EMPTY;
            AMD_VI_DRIVER_DOMAINS.fetch_sub(1, Ordering::Relaxed);
            Some((root, has_reserved))
        } else {
            None
        }
    }

    fn get_or_create_vm_domain(
        &mut self,
        mem: &mut Memory,
        hhdm: u64,
        hw_domain_id: u16,
        source_root: u64,
    ) -> Result<usize, ()> {
        if let Some(idx) = self
            .vm_domains
            .iter()
            .position(|d| d.in_use && d.hw_domain_id == hw_domain_id)
        {
            return (self.vm_domains[idx].source_root_phys == source_root)
                .then_some(idx)
                .ok_or(());
        }
        let idx = self.vm_domains.iter().position(|d| !d.in_use).ok_or(())?;
        let io_pt_root_phys = mem.alloc_zeroed_frame().map_err(|_| ())?;
        if mirror_guest_pt_to_io_pt(mem, hhdm, source_root, io_pt_root_phys, 4).is_err() {
            let _ = free_io_pt_children(mem, hhdm, io_pt_root_phys, 4);
            mem.free_frame(io_pt_root_phys);
            return Err(());
        }
        self.vm_domains[idx] = VmDomain {
            in_use: true,
            hw_domain_id,
            source_root_phys: source_root,
            io_pt_root_phys,
            bound_devices: 0,
        };
        Ok(idx)
    }

    fn release_devid_tag(&mut self, prev: u8) -> (Option<u16>, Option<(u64, bool)>, Option<u64>) {
        if prev >= TAG_VM_BASE {
            let i = usize::from(prev - TAG_VM_BASE);
            if i < MAX_VM_DOMAINS && self.vm_domains[i].in_use {
                let dom_id = self.vm_domains[i].hw_domain_id;
                AMD_VI_PASSTHROUGH_DEVS.fetch_sub(1, Ordering::Relaxed);
                self.vm_domains[i].bound_devices =
                    self.vm_domains[i].bound_devices.saturating_sub(1);
                let freed = (self.vm_domains[i].bound_devices == 0).then(|| {
                    let r = self.vm_domains[i].io_pt_root_phys;
                    self.vm_domains[i] = VmDomain::EMPTY;
                    r
                });
                return (Some(dom_id), None, freed);
            }
            (None, None, None)
        } else if prev >= TAG_DRIVER_BASE {
            let i = usize::from(prev - TAG_DRIVER_BASE);
            if i < MAX_DRIVER_DOMAINS && self.driver_domains[i].in_use {
                let dom_id = self.driver_domains[i].domain_id;
                self.driver_domains[i].bound_devices =
                    self.driver_domains[i].bound_devices.saturating_sub(1);
                return (Some(dom_id), self.maybe_reclaim_driver_domain(i), None);
            }
            (None, None, None)
        } else {
            (Some(HOST_DOMAIN_ID), None, None)
        }
    }

    fn rebind_devid(
        &mut self,
        mem: &mut Memory,
        hhdm: u64,
        devid_u16: u16,
        new_tag: u8,
        new_root: u64,
        new_dom: u16,
    ) {
        let devid = usize::from(devid_u16);
        let prev_tag = self.devid_tag[devid];
        let (prev_dom, freed_drv, freed_vm) = if prev_tag != new_tag {
            let released = self.release_devid_tag(prev_tag);
            self.devid_tag[devid] = new_tag;
            if new_tag >= TAG_VM_BASE {
                let i = usize::from(new_tag - TAG_VM_BASE);
                self.vm_domains[i].bound_devices =
                    self.vm_domains[i].bound_devices.saturating_add(1);
                AMD_VI_PASSTHROUGH_DEVS.fetch_add(1, Ordering::Relaxed);
            } else if new_tag >= TAG_DRIVER_BASE {
                let i = usize::from(new_tag - TAG_DRIVER_BASE);
                self.driver_domains[i].bound_devices =
                    self.driver_domains[i].bound_devices.saturating_add(1);
            }
            released
        } else {
            (None, None, None)
        };

        self.write_dte_targets(hhdm, devid, new_root, new_dom);
        self.flush_dte_and_domains(hhdm, devid_u16, new_dom, prev_dom);
        if let Some((root, has_reserved)) = freed_drv {
            free_driver_pt_root(mem, hhdm, root, has_reserved);
        }
        if let Some(vm_root) = freed_vm {
            let _ = free_io_pt_children(mem, hhdm, vm_root, 4);
            mem.free_frame(vm_root);
        }
    }
}

static mut AMD_VI_STATE: AmdViState = AmdViState::EMPTY;

struct AmdViGuard;
impl Drop for AmdViGuard {
    fn drop(&mut self) {
        AMD_VI_LOCK.store(false, Ordering::Release);
    }
}

fn with_amd_vi_lock<R>(f: impl FnOnce(&mut AmdViState) -> R) -> R {
    while AMD_VI_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    let _guard = AmdViGuard;
    // SAFETY: `AMD_VI_LOCK` serializes all access to `AMD_VI_STATE` for `_guard`'s lifetime.
    f(unsafe { &mut *core::ptr::addr_of_mut!(AMD_VI_STATE) })
}

fn read64(va: u64, off: usize) -> u64 {
    debug_assert!(va != 0 && off + 8 <= Ivrs::MMIO_SIZE && off.is_multiple_of(8));
    // SAFETY: `va` is a permanently mapped uncached 16 KiB AMD-Vi MMIO aperture.
    unsafe { ((va as usize + off) as *const u64).read_volatile() }
}

fn write64(va: u64, off: usize, val: u64) {
    debug_assert!(va != 0 && off + 8 <= Ivrs::MMIO_SIZE && off.is_multiple_of(8));
    // SAFETY: `va` is a permanently mapped uncached 16 KiB AMD-Vi MMIO aperture;
    // writes are serialized under `AMD_VI_LOCK` or during single-CPU init.
    unsafe { ((va as usize + off) as *mut u64).write_volatile(val) }
}

fn read_phys_u64(hhdm: u64, phys: u64) -> u64 {
    debug_assert!(phys.is_multiple_of(8));
    // SAFETY: `phys` lies in an owned AMD-Vi RAM table mapped in HHDM under `AMD_VI_LOCK`.
    unsafe { ((hhdm + phys) as *const u64).read_volatile() }
}

fn write_phys_u64(hhdm: u64, phys: u64, val: u64) {
    debug_assert!(phys.is_multiple_of(8));
    // SAFETY: `phys` lies in an owned AMD-Vi RAM table mapped in HHDM under `AMD_VI_LOCK`.
    unsafe { ((hhdm + phys) as *mut u64).write_volatile(val) }
}

fn read_table_u64(hhdm: u64, table_phys: u64, idx: usize) -> u64 {
    debug_assert!(idx < 512 && table_phys.is_multiple_of(PAGE_SIZE));
    read_phys_u64(hhdm, table_phys + (idx as u64) * 8)
}

fn write_table_u64(hhdm: u64, table_phys: u64, idx: usize, val: u64) {
    debug_assert!(idx < 512 && table_phys.is_multiple_of(PAGE_SIZE));
    write_phys_u64(hhdm, table_phys + (idx as u64) * 8, val);
}

fn alloc_contiguous_devtab(
    memory: &mut Memory,
) -> Option<([Option<DmaRegion>; DEVTAB_MAX_CHUNKS], usize, u64, usize)> {
    let first = memory.allocate_dma(DEVTAB_CHUNK_PAGES).ok()?;
    let base_phys = first.physical(0);
    let mut chunks: [Option<DmaRegion>; DEVTAB_MAX_CHUNKS] = [const { None }; DEVTAB_MAX_CHUNKS];
    chunks[0] = Some(first);
    let (mut count, mut pages) = (1usize, DEVTAB_CHUNK_PAGES);
    while count < DEVTAB_MAX_CHUNKS {
        let Ok(next) = memory.allocate_dma(DEVTAB_CHUNK_PAGES) else {
            break;
        };
        if next.physical(0) == base_phys + (pages as u64) * PAGE_SIZE {
            chunks[count] = Some(next);
            count += 1;
            pages += DEVTAB_CHUNK_PAGES;
        } else {
            // SAFETY: Freshly allocated region never exposed to any hardware device.
            unsafe { memory.release_dma(next) };
            break;
        }
    }
    Some((chunks, count, base_phys, pages))
}

fn program_ivhd_unit(
    memory: &mut Memory,
    hhdm: u64,
    va: u64,
    segment: u16,
    host_pt_root: u64,
) -> Option<IvhdState> {
    let (mut chunks, chunk_count, devtab_phys, devtab_pages) = alloc_contiguous_devtab(memory)?;
    let mut aux = [0u64; 3]; // [cmd_buf_phys, evt_log_phys, comp_phys]
    let mut aux_len = 0usize;
    while aux_len < 3 {
        let Ok(frame) = memory.alloc_zeroed_frame() else {
            for &f in &aux[..aux_len] {
                memory.free_frame(f);
            }
            for slot in &mut chunks[..chunk_count] {
                if let Some(region) = slot.take() {
                    // SAFETY: Init failed with IOMMU disabled; no device references this memory.
                    unsafe { memory.release_dma(region) };
                }
            }
            return None;
        };
        aux[aux_len] = frame;
        aux_len += 1;
    }
    let [cmd_buf_phys, evt_log_phys, comp_phys] = aux;

    let devtab_entries = (devtab_pages * DTES_PER_PAGE).min(MAX_TRACKED_DEVIDS);
    let mut unit = IvhdState {
        active: true,
        va,
        segment,
        devtab_phys,
        devtab_pages,
        devtab_entries,
        cmd_buf_phys,
        comp_phys,
        cmd_tail: 0,
        comp_seq: 0,
    };

    // Strict default-deny: every DTE points to host DOMAIN_ID = 1 with ZERO RAM mapped.
    for devid in 0..devtab_entries {
        unit.write_dte(hhdm, devid, host_pt_root, HOST_DOMAIN_ID);
    }
    fence(Ordering::SeqCst);

    write64(va, Ivrs::MMIO_CONTROL, 0);
    write64(
        va,
        Ivrs::MMIO_DEV_TAB_BASE,
        Ivrs::encode_devtab_base(devtab_phys, devtab_pages),
    );
    write64(
        va,
        Ivrs::MMIO_CMD_BUF_BASE,
        Ivrs::encode_ring_base(cmd_buf_phys, Ivrs::RING_LEN_256),
    );
    write64(
        va,
        Ivrs::MMIO_EVT_LOG_BASE,
        Ivrs::encode_ring_base(evt_log_phys, Ivrs::RING_LEN_256),
    );
    for reg in [
        Ivrs::MMIO_CMD_BUF_HEAD,
        Ivrs::MMIO_CMD_BUF_TAIL,
        Ivrs::MMIO_EVT_LOG_HEAD,
        Ivrs::MMIO_EVT_LOG_TAIL,
    ] {
        write64(va, reg, 0);
    }
    fence(Ordering::SeqCst);

    let ctrl = Ivrs::CTRL_IOMMU_EN | Ivrs::CTRL_EVENT_LOG_EN | Ivrs::CTRL_CMD_BUF_EN;
    write64(va, Ivrs::MMIO_CONTROL, ctrl);
    fence(Ordering::SeqCst);

    let synced = (read64(va, Ivrs::MMIO_CONTROL) & Ivrs::CTRL_IOMMU_EN) != 0
        && unit.enqueue_cmd(hhdm, Ivrs::encode_cmd_inval_all())
        && unit.ring_and_wait(hhdm);
    if !synced {
        write64(va, Ivrs::MMIO_CONTROL, 0);
        for f in aux {
            memory.free_frame(f);
        }
        for slot in &mut chunks[..chunk_count] {
            if let Some(region) = slot.take() {
                // SAFETY: Unit enable failed and CTRL_REG was cleared to 0.
                unsafe { memory.release_dma(region) };
            }
        }
        return None;
    }
    Some(unit)
}

pub(crate) fn is_enabled() -> bool {
    AMD_VI_ENABLED.load(Ordering::Acquire)
}

pub(crate) fn devtab_pages() -> u64 {
    AMD_VI_DEVTAB_PAGES.load(Ordering::Acquire)
}

pub(crate) fn status() -> IommuStatus {
    let enabled = AMD_VI_ENABLED.load(Ordering::Acquire);
    IommuStatus {
        units: AMD_VI_UNITS.load(Ordering::Acquire),
        active_units: AMD_VI_ACTIVE_UNITS.load(Ordering::Acquire),
        enabled,
        levels: if enabled { 4 } else { 0 },
        mapped_pages: AMD_VI_MAPPED_PAGES.load(Ordering::Acquire),
        iotlb_flushes: AMD_VI_IOTLB_FLUSHES.load(Ordering::Acquire),
        driver_domains: AMD_VI_DRIVER_DOMAINS.load(Ordering::Acquire),
        ivrs_units: AMD_VI_IVRS_UNITS.load(Ordering::Acquire),
    }
}

/// Initializes up to `MAX_IVHD_UNITS = 4` deduplicated AMD-Vi units from ACPI `IVRS`.
pub(crate) fn initialize(memory: &mut Memory, ivrs: &Ivrs) -> IommuStatus {
    let raw_count = ivrs.ivhd_units.len() as u64;
    AMD_VI_IVRS_UNITS.store(raw_count, Ordering::Release);
    if raw_count == 0 {
        return status();
    }

    let mut ordered = [0usize; MAX_IVHD_UNITS];
    let mut ordered_len = 0usize;
    let mut seen_bases = [0u64; MAX_IVHD_UNITS];
    for pass in 0..2 {
        for (idx, u) in ivrs.ivhd_units.iter().enumerate() {
            if ordered_len >= MAX_IVHD_UNITS {
                break;
            }
            let primary =
                u.pci_segment == 0 && matches!(u.block_type, IVRS_TYPE_IVHD_11 | IVRS_TYPE_IVHD_40);
            if (pass == 0 && !primary) || (pass == 1 && primary) {
                continue;
            }
            if u.base_address == 0
                || !u.base_address.is_multiple_of(PAGE_SIZE)
                || u.base_address.checked_add(Ivrs::MMIO_SIZE as u64).is_none()
                || seen_bases[..ordered_len].contains(&u.base_address)
            {
                continue;
            }
            seen_bases[ordered_len] = u.base_address;
            ordered[ordered_len] = idx;
            ordered_len += 1;
        }
    }

    AMD_VI_UNITS.store(ordered_len as u64, Ordering::Release);
    let mut probed = [(0u64, 0u16); MAX_IVHD_UNITS];
    let mut probed_len = 0usize;
    for &idx in &ordered[..ordered_len] {
        let u = &ivrs.ivhd_units[idx];
        if let Ok(va) = memory.map_mmio(u.base_address, AMD_VI_MMIO_PAGES)
            && read64(va, Ivrs::MMIO_EXT_FEATURES) != u64::MAX
        {
            probed[probed_len] = (va, u.pci_segment);
            probed_len += 1;
        }
    }
    if probed_len == 0 {
        return status();
    }

    let Ok((ivmd_regions, ivmd_count)) = plan_ivmd_regions(&ivrs.ivmd_entries, MAX_IOVA_4LEVEL)
    else {
        return status();
    };

    let Ok(host_pt_root) = memory.alloc_zeroed_frame() else {
        return status();
    };
    let hhdm = memory.hhdm();

    // Identity-map ALL planned Unity/RW IVMD reserved ranges into the host domain
    // BEFORE enabling CTRL_IOMMU_EN on any IVHD unit; fail closed with zero leaked
    // frames if any region fails to map so firmware DMA never faults under translation.
    let mut mapped_any = false;
    for region in &ivmd_regions[..ivmd_count] {
        match map_range_in_root_perms(
            memory,
            hhdm,
            host_pt_root,
            region.base_page,
            region.pages,
            region.read,
            region.write,
        ) {
            Ok(added) => {
                if added > 0 {
                    mapped_any = true;
                }
            }
            Err(()) => {
                free_driver_pt_root(memory, hhdm, host_pt_root, mapped_any);
                return status();
            }
        }
    }
    fence(Ordering::SeqCst);

    let mut activated = [IvhdState::EMPTY; MAX_IVHD_UNITS];
    let (mut active_count, mut min_pages) = (0usize, usize::MAX);
    for &(va, seg) in &probed[..probed_len] {
        if let Some(u) = program_ivhd_unit(memory, hhdm, va, seg, host_pt_root) {
            min_pages = min_pages.min(u.devtab_pages);
            activated[active_count] = u;
            active_count += 1;
        }
    }
    if active_count == 0 {
        free_driver_pt_root(memory, hhdm, host_pt_root, mapped_any);
        return status();
    }

    with_amd_vi_lock(|s| {
        s.units = activated;
        s.active_units = active_count;
        s.host_pt_root_phys = host_pt_root;
        s.ivmd_regions = ivmd_regions;
        s.ivmd_count = ivmd_count;
    });
    AMD_VI_DEVTAB_PAGES.store(min_pages as u64, Ordering::Release);
    AMD_VI_ACTIVE_UNITS.store(active_count as u64, Ordering::Release);
    AMD_VI_ENABLED.store(true, Ordering::Release);
    status()
}

pub(crate) fn map_dma_range(memory: &mut Memory, phys_base: u64, pages: u64) -> Result<(), ()> {
    if !is_enabled() || pages == 0 {
        return Ok(());
    }
    let hhdm = memory.hhdm();
    with_amd_vi_lock(|s| {
        let res = map_range_in_root(memory, hhdm, s.host_pt_root_phys, phys_base, pages);
        s.flush_domain_pages(hhdm, HOST_DOMAIN_ID);
        res.map(|_| ())
    })
}

pub(crate) fn unmap_dma_range(memory: &mut Memory, phys_base: u64, pages: u64) {
    if !is_enabled() || pages == 0 {
        return;
    }
    let hhdm = memory.hhdm();
    with_amd_vi_lock(|s| {
        let _ = unmap_range_in_root(memory, hhdm, s.host_pt_root_phys, phys_base, pages);
        s.flush_domain_pages(hhdm, HOST_DOMAIN_ID);
    });
}

pub(crate) fn bind_owner_device(
    memory: &mut Memory,
    owner: u64,
    bus: u8,
    device: u8,
    function: u8,
) -> Result<(), ()> {
    if !is_enabled() {
        return Ok(());
    }
    let (hhdm, devid) = (memory.hhdm(), Ivrs::devid_of(bus, device, function));
    with_amd_vi_lock(|s| {
        if !s.devid_in_bounds(usize::from(devid)) {
            return Err(());
        }
        let (idx, created) = s.get_or_create_driver_domain(memory, owner)?;
        let (root, dom) = (
            s.driver_domains[idx].pt_root_phys,
            s.driver_domains[idx].domain_id,
        );
        // Identity-map all matching IVMD regions into this driver's isolated I/O page
        // table BEFORE rebinding the device's DTE.
        let mut log = MappedRunLog::<MAX_IVMD_ENTRIES>::EMPTY;
        for i in 0..s.ivmd_count {
            let region = s.ivmd_regions[i];
            if !region.entry.applies_to(devid) {
                continue;
            }
            if map_ivmd_in_root(memory, hhdm, root, region, &mut log).is_err() {
                let total_added = log.total_pages();
                if created {
                    if let Some((r, _)) = s.maybe_reclaim_driver_domain(idx) {
                        free_driver_pt_root(memory, hhdm, r, total_added > 0);
                    }
                } else if total_added > 0 {
                    let mut removed = 0u64;
                    for &(base, pages) in log.runs().iter().rev() {
                        removed = removed
                            .saturating_add(unmap_range_in_root(memory, hhdm, root, base, pages));
                    }
                    let leftover = total_added.saturating_sub(removed);
                    s.driver_domains[idx].reserved_pages = s.driver_domains[idx]
                        .reserved_pages
                        .saturating_add(leftover);
                    s.flush_domain_pages(hhdm, dom);
                }
                return Err(());
            }
        }
        s.driver_domains[idx].reserved_pages = s.driver_domains[idx]
            .reserved_pages
            .saturating_add(log.total_pages());
        fence(Ordering::SeqCst);
        s.rebind_devid(
            memory,
            hhdm,
            devid,
            TAG_DRIVER_BASE + (idx as u8),
            root,
            dom,
        );
        Ok(())
    })
}

pub(crate) fn map_owner_dma_range(
    memory: &mut Memory,
    owner: u64,
    phys_base: u64,
    pages: u64,
) -> Result<(), ()> {
    if !is_enabled() || pages == 0 {
        return Ok(());
    }
    let hhdm = memory.hhdm();
    with_amd_vi_lock(|s| {
        let (idx, _) = s.get_or_create_driver_domain(memory, owner)?;
        let (root, dom) = (
            s.driver_domains[idx].pt_root_phys,
            s.driver_domains[idx].domain_id,
        );
        match map_range_in_root(memory, hhdm, root, phys_base, pages) {
            Ok(added) => {
                s.driver_domains[idx].mapped_pages =
                    s.driver_domains[idx].mapped_pages.saturating_add(added);
                s.flush_domain_pages(hhdm, dom);
                Ok(())
            }
            Err(()) => {
                let freed = s.maybe_reclaim_driver_domain(idx);
                s.flush_domain_pages(hhdm, dom);
                if let Some((root_phys, has_res)) = freed {
                    free_driver_pt_root(memory, hhdm, root_phys, has_res);
                }
                Err(())
            }
        }
    })
}

pub(crate) fn unmap_owner_dma_range(memory: &mut Memory, owner: u64, phys_base: u64, pages: u64) {
    if !is_enabled() || pages == 0 {
        return;
    }
    let hhdm = memory.hhdm();
    with_amd_vi_lock(|s| {
        let Some(idx) = s.find_driver_domain(owner) else {
            return;
        };
        let (root, dom) = (
            s.driver_domains[idx].pt_root_phys,
            s.driver_domains[idx].domain_id,
        );
        let removed = unmap_range_in_root(memory, hhdm, root, phys_base, pages);
        s.driver_domains[idx].mapped_pages =
            s.driver_domains[idx].mapped_pages.saturating_sub(removed);
        let freed = s.maybe_reclaim_driver_domain(idx);
        s.flush_domain_pages(hhdm, dom);
        if let Some((root_phys, has_res)) = freed {
            free_driver_pt_root(memory, hhdm, root_phys, has_res);
        }
    });
}

pub(crate) fn unbind_owner_device(
    memory: &mut Memory,
    owner: u64,
    bus: u8,
    device: u8,
    function: u8,
) {
    if !is_enabled() {
        return;
    }
    let (hhdm, devid) = (memory.hhdm(), Ivrs::devid_of(bus, device, function));
    with_amd_vi_lock(|s| {
        if !s.devid_in_bounds(usize::from(devid)) {
            return;
        }
        let Some(idx) = s.find_driver_domain(owner) else {
            return;
        };
        let dom = s.driver_domains[idx].domain_id;
        if s.devid_tag[usize::from(devid)] == TAG_DRIVER_BASE + (idx as u8) {
            let host = s.host_pt_root_phys;
            s.rebind_devid(memory, hhdm, devid, TAG_HOST, host, HOST_DOMAIN_ID);
        } else if let Some((root, has_res)) = s.maybe_reclaim_driver_domain(idx) {
            s.flush_domain_pages(hhdm, dom);
            free_driver_pt_root(memory, hhdm, root, has_res);
        }
    });
}

pub(crate) fn release_owner_domain(memory: &mut Memory, owner: u64) {
    if !is_enabled() {
        return;
    }
    let hhdm = memory.hhdm();
    with_amd_vi_lock(|s| {
        let Some(idx) = s.find_driver_domain(owner) else {
            return;
        };
        let (tag, host, dom) = (
            TAG_DRIVER_BASE + (idx as u8),
            s.host_pt_root_phys,
            s.driver_domains[idx],
        );
        s.driver_domains[idx] = DriverDomain::EMPTY;
        AMD_VI_DRIVER_DOMAINS.fetch_sub(1, Ordering::Relaxed);

        let mut flushed = false;
        for devid in 0..MAX_TRACKED_DEVIDS {
            if s.devid_tag[devid] == tag {
                s.write_dte_targets(hhdm, devid, host, HOST_DOMAIN_ID);
                s.devid_tag[devid] = TAG_HOST;
                s.flush_dte_and_domains(hhdm, devid as u16, dom.domain_id, Some(HOST_DOMAIN_ID));
                flushed = true;
            }
        }
        if !flushed {
            s.flush_domain_pages(hhdm, dom.domain_id);
        }
        let has_children = dom.mapped_pages > 0 || dom.reserved_pages > 0;
        free_driver_pt_root(memory, hhdm, dom.pt_root_phys, has_children);
    });
}

pub(crate) fn assign_device_to_vm_domain(
    memory: &mut Memory,
    bus: u8,
    device: u8,
    function: u8,
    vm_domain_id: u64,
    ept_root_phys: u64,
) -> Result<(), ()> {
    if !is_enabled()
        || vm_domain_id <= u64::from(HOST_DOMAIN_ID)
        || !ept_root_phys.is_multiple_of(PAGE_SIZE)
    {
        return Err(());
    }
    let hw_dom =
        u16::try_from(vm_domain_id.checked_add(VM_DOMAIN_OFFSET).ok_or(())?).map_err(|_| ())?;
    let (hhdm, devid) = (memory.hhdm(), Ivrs::devid_of(bus, device, function));
    with_amd_vi_lock(|s| {
        if !s.devid_in_bounds(usize::from(devid)) {
            return Err(());
        }
        let idx = s.get_or_create_vm_domain(memory, hhdm, hw_dom, ept_root_phys)?;
        let root = s.vm_domains[idx].io_pt_root_phys;
        s.rebind_devid(memory, hhdm, devid, TAG_VM_BASE + (idx as u8), root, hw_dom);
        Ok(())
    })
}

pub(crate) fn sync_vm_domain(
    memory: &mut Memory,
    vm_domain_id: u64,
    ept_root_phys: u64,
) -> Result<(), ()> {
    if !is_enabled()
        || vm_domain_id <= u64::from(HOST_DOMAIN_ID)
        || !ept_root_phys.is_multiple_of(PAGE_SIZE)
    {
        return Ok(());
    }
    let hw_dom =
        u16::try_from(vm_domain_id.checked_add(VM_DOMAIN_OFFSET).ok_or(())?).map_err(|_| ())?;
    let hhdm = memory.hhdm();
    with_amd_vi_lock(|s| {
        let Some(idx) = s.vm_domains.iter().position(|d| {
            d.in_use && d.hw_domain_id == hw_dom && d.source_root_phys == ept_root_phys
        }) else {
            return Ok(());
        };
        let new_root = memory.alloc_zeroed_frame().map_err(|_| ())?;
        if mirror_guest_pt_to_io_pt(memory, hhdm, ept_root_phys, new_root, 4).is_err() {
            let _ = free_io_pt_children(memory, hhdm, new_root, 4);
            memory.free_frame(new_root);
            return Err(());
        }
        let old_root = s.vm_domains[idx].io_pt_root_phys;
        s.vm_domains[idx].io_pt_root_phys = new_root;
        let tag = TAG_VM_BASE + (idx as u8);
        let mut flushed = false;
        for devid in 0..MAX_TRACKED_DEVIDS {
            if s.devid_tag[devid] == tag {
                s.write_dte_targets(hhdm, devid, new_root, hw_dom);
                s.flush_dte_and_domains(hhdm, devid as u16, hw_dom, None);
                flushed = true;
            }
        }
        if !flushed {
            s.flush_domain_pages(hhdm, hw_dom);
        }
        let _ = free_io_pt_children(memory, hhdm, old_root, 4);
        memory.free_frame(old_root);
        Ok(())
    })
}

pub(crate) fn detach_device_to_host_domain(memory: &mut Memory, bus: u8, device: u8, function: u8) {
    if !is_enabled() {
        return;
    }
    let (hhdm, devid) = (memory.hhdm(), Ivrs::devid_of(bus, device, function));
    with_amd_vi_lock(|s| {
        if !s.devid_in_bounds(usize::from(devid)) || s.devid_tag[usize::from(devid)] == TAG_HOST {
            return;
        }
        let host = s.host_pt_root_phys;
        s.rebind_devid(memory, hhdm, devid, TAG_HOST, host, HOST_DOMAIN_ID);
    });
}

fn free_driver_pt_root(mem: &mut Memory, hhdm: u64, root: u64, free_children: bool) {
    if free_children {
        let leftover = free_io_pt_children(mem, hhdm, root, 4);
        if leftover > 0 {
            AMD_VI_MAPPED_PAGES.fetch_sub(leftover, Ordering::Relaxed);
        }
    }
    mem.free_frame(root);
}

fn map_ivmd_in_root(
    mem: &mut Memory,
    hhdm: u64,
    root: u64,
    region: IvmdRegion,
    log: &mut MappedRunLog<MAX_IVMD_ENTRIES>,
) -> Result<(), ()> {
    for idx in 0..region.pages {
        let addr = region.base_page + idx * PAGE_SIZE;
        if map_single_page_perms(mem, hhdm, root, addr, region.read, region.write)? {
            log.record_page(addr);
        }
    }
    Ok(())
}

fn map_range_in_root(
    mem: &mut Memory,
    hhdm: u64,
    root: u64,
    phys_base: u64,
    pages: u64,
) -> Result<u64, ()> {
    map_range_in_root_perms(mem, hhdm, root, phys_base, pages, true, true)
}

fn map_range_in_root_perms(
    mem: &mut Memory,
    hhdm: u64,
    root: u64,
    phys_base: u64,
    pages: u64,
    read: bool,
    write: bool,
) -> Result<u64, ()> {
    let (mut mapped, mut added) = (0u64, 0u64);
    while mapped < pages {
        match map_single_page_perms(mem, hhdm, root, phys_base + mapped * PAGE_SIZE, read, write) {
            Ok(is_new) => {
                added += u64::from(is_new);
                mapped += 1;
            }
            Err(()) => {
                let _ = unmap_range_in_root(mem, hhdm, root, phys_base, mapped);
                return Err(());
            }
        }
    }
    Ok(added)
}

fn unmap_range_in_root(mem: &mut Memory, hhdm: u64, root: u64, phys_base: u64, pages: u64) -> u64 {
    let mut removed = 0u64;
    for idx in 0..pages {
        removed += u64::from(unmap_single_page(
            mem,
            hhdm,
            root,
            phys_base + idx * PAGE_SIZE,
        ));
    }
    removed
}

fn map_single_page_perms(
    mem: &mut Memory,
    hhdm: u64,
    root_phys: u64,
    addr: u64,
    read: bool,
    write: bool,
) -> Result<bool, ()> {
    let mut created = [(0u64, 0usize, 0u64); 3];
    let mut created_len = 0usize;
    let mut table = root_phys;

    for lvl in (2..=4u8).rev() {
        let idx = Ivrs::io_pt_index(addr, lvl);
        let entry = read_table_u64(hhdm, table, idx);
        table = if entry & Ivrs::IO_PTE_PR != 0 {
            entry & Ivrs::ADDR_MASK
        } else {
            let Ok(child) = mem.alloc_zeroed_frame() else {
                for &(parent, p_idx, frame) in created[..created_len].iter().rev() {
                    write_table_u64(hhdm, parent, p_idx, 0);
                    mem.free_frame(frame);
                }
                return Err(());
            };
            write_table_u64(
                hhdm,
                table,
                idx,
                Ivrs::encode_io_pte(child, lvl - 1, true, true),
            );
            created[created_len] = (table, idx, child);
            created_len += 1;
            child
        };
    }

    let leaf_idx = Ivrs::io_pt_index(addr, 1);
    let prev = read_table_u64(hhdm, table, leaf_idx);
    let already_present = prev & Ivrs::IO_PTE_PR != 0;
    let eff_read = read || (already_present && (prev & Ivrs::IO_PTE_IR) != 0);
    let eff_write = write || (already_present && (prev & Ivrs::IO_PTE_IW) != 0);
    write_table_u64(
        hhdm,
        table,
        leaf_idx,
        Ivrs::encode_io_pte(addr, 0, eff_read, eff_write),
    );
    if !already_present {
        AMD_VI_MAPPED_PAGES.fetch_add(1, Ordering::Relaxed);
        Ok(true)
    } else {
        Ok(false)
    }
}

fn unmap_single_page(mem: &mut Memory, hhdm: u64, root_phys: u64, addr: u64) -> bool {
    let mut path = [(0u64, 0usize); 4];
    let mut table = root_phys;
    for (depth, slot) in path.iter_mut().enumerate() {
        let lvl = 4 - (depth as u8);
        let idx = Ivrs::io_pt_index(addr, lvl);
        *slot = (table, idx);
        let entry = read_table_u64(hhdm, table, idx);
        if entry & Ivrs::IO_PTE_PR == 0 {
            return false;
        }
        if lvl > 1 {
            table = entry & Ivrs::ADDR_MASK;
        }
    }

    write_table_u64(hhdm, path[3].0, path[3].1, 0);
    AMD_VI_MAPPED_PAGES.fetch_sub(1, Ordering::Relaxed);
    for depth in (1..=3usize).rev() {
        let child = path[depth].0;
        if (0..512).any(|i| read_table_u64(hhdm, child, i) != 0) {
            break;
        }
        write_table_u64(hhdm, path[depth - 1].0, path[depth - 1].1, 0);
        mem.free_frame(child);
    }
    true
}

fn free_io_pt_children(mem: &mut Memory, hhdm: u64, table: u64, level: u8) -> u64 {
    debug_assert!((1..=4).contains(&level));
    let mut cleared = 0u64;
    for idx in 0..512 {
        let entry = read_table_u64(hhdm, table, idx);
        if entry & Ivrs::IO_PTE_PR == 0 {
            continue;
        }
        if level == 1 {
            write_table_u64(hhdm, table, idx, 0);
            cleared += 1;
        } else {
            let child = entry & Ivrs::ADDR_MASK;
            cleared += free_io_pt_children(mem, hhdm, child, level - 1);
            write_table_u64(hhdm, table, idx, 0);
            mem.free_frame(child);
        }
    }
    cleared
}

fn mirror_guest_pt_to_io_pt(
    mem: &mut Memory,
    hhdm: u64,
    guest_table: u64,
    io_table: u64,
    level: u8,
) -> Result<u64, ()> {
    debug_assert!((1..=4).contains(&level));
    let mut mapped = 0u64;
    for idx in 0..512 {
        let entry = read_table_u64(hhdm, guest_table, idx);
        if entry & 1 == 0 {
            continue;
        }
        if level == 1 {
            let pte = Ivrs::encode_io_pte(entry & Ivrs::ADDR_MASK, 0, true, (entry & 2) != 0);
            write_table_u64(hhdm, io_table, idx, pte);
            mapped += 1;
        } else if (level != 2 && level != 3) || (entry & (1 << 7)) == 0 {
            let child_io = mem.alloc_zeroed_frame().map_err(|_| ())?;
            match mirror_guest_pt_to_io_pt(mem, hhdm, entry & Ivrs::ADDR_MASK, child_io, level - 1)
            {
                Ok(n) if n > 0 => {
                    write_table_u64(
                        hhdm,
                        io_table,
                        idx,
                        Ivrs::encode_io_pte(child_io, level - 1, true, true),
                    );
                    mapped += n;
                }
                Ok(_) => mem.free_frame(child_io),
                Err(()) => {
                    let _ = free_io_pt_children(mem, hhdm, child_io, level - 1);
                    mem.free_frame(child_io);
                    return Err(());
                }
            }
        }
    }
    Ok(mapped)
}
