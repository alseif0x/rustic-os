// SPDX-License-Identifier: Apache-2.0
//! Pure Ring-3 hardware-capability manager: exclusive PCIe claims, user MMIO
//! BAR window bookkeeping, and user DMA buffer window bookkeeping.
//!
//! Performs zero CPU instructions, page-table mutations, or pointer accesses;
//! the architecture and runtime layers execute ECAM/PCI writes, MMIO/DMA
//! mappings, and teardown using the ranges returned here.

use crate::{
    memory::PAGE_SIZE,
    pci::{BarKind, Bdf, PciDevice},
};
use alloc::{vec, vec::Vec};
use rustic_abi::hw::{
    BAR_IO, BAR_MEM32, BAR_MEM64, FramebufferInfo, MAX_BARS, MAX_VIRTIO_CAPS, PCI_MATCH_CLASS,
    PciBarInfo, PciDeviceInfo, VirtioCapInfo, dma_pages_valid,
};

/// First virtual address of the per-process 256 MiB user MMIO mapping window.
pub const MMIO_WINDOW_BASE: u64 = 0x4000_0000;
/// Exclusive upper bound of the per-process user MMIO mapping window.
pub const MMIO_WINDOW_END: u64 = 0x5000_0000;
/// First virtual address of the per-process 256 MiB user DMA mapping window.
pub const DMA_WINDOW_BASE: u64 = 0x5000_0000;
/// Exclusive upper bound of the per-process user DMA mapping window.
pub const DMA_WINDOW_END: u64 = 0x6000_0000;

/// Maximum concurrent claimed PCIe devices across all processes.
pub const MAX_CLAIMS: usize = 64;
/// Maximum concurrent claimed PCIe devices per process.
pub const CLAIMS_PER_OWNER: usize = 16;
/// Maximum active user MMIO BAR mappings across all processes.
pub const MAX_MMIO_MAPPINGS: usize = 128;
/// Maximum active user MMIO BAR mappings per process.
pub const MAX_MMIO_PER_OWNER: usize = 32;
/// Maximum active user DMA buffers across all processes.
pub const MAX_DMA_BUFFERS: usize = 128;
/// Maximum active user DMA buffers per process.
pub const MAX_DMA_PER_OWNER: usize = 32;

const HANDLE_DOMAIN: u8 = 3;
const RIGHT_DEVICE: u8 = 1;

const _: () = assert!(MMIO_WINDOW_BASE >= crate::memory::vmo::WINDOW_END);
const _: () = assert!(MMIO_WINDOW_END <= DMA_WINDOW_BASE);
const _: () = assert!(DMA_WINDOW_END <= crate::process::threads::WINDOW_BASE);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HwError {
    Handle,
    Denied,
    NotFound,
    Busy,
    Invalid,
    Size,
    Address,
    Full,
}

impl From<crate::handles::Error> for HwError {
    fn from(error: crate::handles::Error) -> Self {
        match error {
            crate::handles::Error::Handle => Self::Handle,
            crate::handles::Error::Denied => Self::Denied,
            crate::handles::Error::Quota => Self::Full,
        }
    }
}

impl From<HwError> for rustic_abi::runtime::Error {
    fn from(error: HwError) -> Self {
        match error {
            HwError::Handle | HwError::NotFound => Self::NotFound,
            HwError::Denied => Self::Denied,
            HwError::Busy => Self::Busy,
            HwError::Invalid => Self::Invalid,
            HwError::Size => Self::Size,
            HwError::Address => Self::Address,
            HwError::Full => Self::Full,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MmioMapping {
    owner: u64,
    dev_index: usize,
    bar_index: u8,
    va_base: u64,
    phys_base: u64,
    pages: u64,
}

/// Validated physical UEFI GOP framebuffer descriptor registered during boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FramebufferDesc {
    pub phys_base: u64,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub bpp: u8,
    pub red_shift: u8,
    pub green_shift: u8,
    pub blue_shift: u8,
    pub size_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FbMapping {
    owner: u64,
    va_base: u64,
    phys_base: u64,
    pages: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DmaMapping {
    owner: u64,
    va_base: u64,
    phys_base: u64,
    pages: u64,
}

/// Pure owner of enumerated PCIe devices, exclusive Ring-3 device claims,
/// user MMIO BAR windows, user DMA buffer windows, and exclusive GOP framebuffer access.
pub struct HwTable {
    devices: Vec<PciDevice>,
    claimed_by: Vec<Option<u64>>,
    handles: crate::handles::Table<usize, MAX_CLAIMS, CLAIMS_PER_OWNER>,
    mmio: Vec<MmioMapping>,
    dma: Vec<DmaMapping>,
    framebuffer: Option<FramebufferDesc>,
    fb_mapping: Option<FbMapping>,
}

impl Default for HwTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Per-owner hardware teardown lists: `(claimed_bdfs, mmio_va_pages, dma_va_phys_pages)`.
pub type OwnerTeardown = (Vec<Bdf>, Vec<(u64, u64)>, Vec<(u64, u64, u64)>);

impl HwTable {
    pub const fn new() -> Self {
        Self {
            devices: Vec::new(),
            claimed_by: Vec::new(),
            handles: crate::handles::Table::new(HANDLE_DOMAIN, RIGHT_DEVICE, 0),
            mmio: Vec::new(),
            dma: Vec::new(),
            framebuffer: None,
            fb_mapping: None,
        }
    }

    /// Registers (or clears) the validated UEFI GOP framebuffer before any mapping exists.
    pub fn register_framebuffer(&mut self, fb: Option<FramebufferDesc>) {
        assert!(
            self.fb_mapping.is_none(),
            "cannot replace framebuffer while mapped"
        );
        self.framebuffer = fb;
    }

    /// Returns the ABI descriptor for the registered framebuffer, if present.
    pub fn framebuffer_info(&self) -> Option<FramebufferInfo> {
        self.framebuffer.map(|fb| FramebufferInfo {
            width: fb.width,
            height: fb.height,
            pitch: fb.pitch,
            bpp: fb.bpp,
            red_shift: fb.red_shift,
            green_shift: fb.green_shift,
            blue_shift: fb.blue_shift,
            flags: 0,
            size_bytes: fb.size_bytes,
        })
    }

    /// Reserves an exclusive mapping of the registered UEFI GOP framebuffer in
    /// [`MMIO_WINDOW_BASE`]..[`MMIO_WINDOW_END`] for `owner`, returning
    /// `(va_base, phys_base, pages)` for the arch layer to map uncached.
    pub fn prepare_fb_map(&mut self, owner: u64) -> Result<(u64, u64, u64), HwError> {
        let fb = self.framebuffer.ok_or(HwError::NotFound)?;
        if self.fb_mapping.is_some() {
            return Err(HwError::Busy);
        }
        if fb.phys_base == 0 || !fb.phys_base.is_multiple_of(PAGE_SIZE) {
            return Err(HwError::Address);
        }
        if fb.size_bytes == 0 {
            return Err(HwError::Size);
        }
        let pages = fb.size_bytes.div_ceil(PAGE_SIZE);
        let byte_len = pages.checked_mul(PAGE_SIZE).ok_or(HwError::Size)?;
        if fb.phys_base.checked_add(byte_len).is_none() {
            return Err(HwError::Address);
        }
        let va_base = allocate_window_va(
            MMIO_WINDOW_BASE,
            MMIO_WINDOW_END,
            pages,
            self.mmio
                .iter()
                .filter(|m| m.owner == owner)
                .map(|m| (m.va_base, m.pages)),
        )?;
        let mapping = FbMapping {
            owner,
            va_base,
            phys_base: fb.phys_base,
            pages,
        };
        self.fb_mapping = Some(mapping);
        Ok((mapping.va_base, mapping.phys_base, mapping.pages))
    }

    /// Reverts a [`Self::prepare_fb_map`] reservation if arch page-table mapping fails.
    pub fn rollback_fb_map(&mut self, owner: u64, va_base: u64) {
        if let Some(fb) = self.fb_mapping
            && fb.owner == owner
            && fb.va_base == va_base
        {
            self.fb_mapping = None;
        }
    }

    /// Populates the table with enumerated PCIe devices before any claims exist.
    pub fn register_devices(&mut self, devices: Vec<PciDevice>) {
        assert_eq!(
            self.live_counts(),
            (0, 0, 0),
            "cannot replace PCI device table with active claims or mappings"
        );
        self.claimed_by = vec![None; devices.len()];
        self.devices = devices;
    }

    /// Number of registered PCIe devices known to this table.
    pub fn device_count(&self) -> usize {
        self.devices.len()
    }

    /// Finds the `index`-th enumerated PCIe device matching `(vendor_id, device_id)`
    /// (or matching `(class, subclass)` when `vendor_id == PCI_MATCH_CLASS`) and
    /// claims it exclusively for `owner`, returning a domain-3 capability handle.
    pub fn find_and_claim(
        &mut self,
        owner: u64,
        vendor_id: u16,
        device_id: u16,
        index: usize,
    ) -> Result<u64, HwError> {
        if vendor_id == 0 || vendor_id == 0xffff {
            return Err(HwError::NotFound);
        }
        let Some((dev_index, _)) = self
            .devices
            .iter()
            .enumerate()
            .filter(|(_, dev)| {
                if vendor_id == PCI_MATCH_CLASS {
                    dev.class == ((device_id >> 8) as u8)
                        && dev.subclass == ((device_id & 0xff) as u8)
                } else {
                    dev.vendor_id == vendor_id && dev.device_id == device_id
                }
            })
            .nth(index)
        else {
            return Err(HwError::NotFound);
        };
        if self.claimed_by[dev_index].is_some() {
            return Err(HwError::Busy);
        }
        let handle = self.handles.grant(owner, dev_index, RIGHT_DEVICE)?;
        self.claimed_by[dev_index] = Some(owner);
        Ok(handle)
    }

    /// Builds the fixed-size ABI descriptor for the PCIe device named by `handle`.
    pub fn device_info(&self, owner: u64, handle: u64) -> Result<PciDeviceInfo, HwError> {
        let dev_index = self.handles.resolve(owner, handle, RIGHT_DEVICE)?;
        let dev = &self.devices[dev_index];

        let mut bars = [PciBarInfo::default(); MAX_BARS];
        for (slot, maybe_bar) in bars.iter_mut().zip(dev.bars.iter()) {
            if let Some(bar) = maybe_bar {
                *slot = PciBarInfo {
                    kind: match bar.kind {
                        BarKind::Memory32 => BAR_MEM32,
                        BarKind::Memory64 => BAR_MEM64,
                        BarKind::Io => BAR_IO,
                    },
                    prefetchable: bar.prefetchable,
                    address: bar.address,
                    size: bar.size,
                };
            }
        }

        let mut virtio_caps = [VirtioCapInfo::default(); MAX_VIRTIO_CAPS];
        let mut cap_count = 0usize;
        if dev.virtio_caps.len() <= MAX_VIRTIO_CAPS {
            for cap in &dev.virtio_caps {
                virtio_caps[cap_count] = VirtioCapInfo {
                    cfg_type: cap.cfg_type,
                    bar: cap.bar,
                    offset: cap.offset,
                    length: cap.length,
                    notify_off_multiplier: cap.notify_off_multiplier,
                };
                cap_count += 1;
            }
        } else {
            // Prefer standard VirtIO 1.0 capability types (1..=5) when truncating.
            for pass in 0..2 {
                for cap in &dev.virtio_caps {
                    if cap_count >= MAX_VIRTIO_CAPS {
                        break;
                    }
                    let standard = (1..=5).contains(&cap.cfg_type);
                    if (pass == 0 && standard) || (pass == 1 && !standard) {
                        virtio_caps[cap_count] = VirtioCapInfo {
                            cfg_type: cap.cfg_type,
                            bar: cap.bar,
                            offset: cap.offset,
                            length: cap.length,
                            notify_off_multiplier: cap.notify_off_multiplier,
                        };
                        cap_count += 1;
                    }
                }
            }
        }

        Ok(PciDeviceInfo {
            bus: dev.bdf.bus,
            device: dev.bdf.device,
            function: dev.bdf.function,
            vendor_id: dev.vendor_id,
            device_id: dev.device_id,
            bars,
            virtio_caps,
            virtio_cap_count: cap_count as u8,
        })
    }

    /// Resolves `handle` owned by `owner` to its PCIe Bus/Device/Function address.
    pub fn resolve_bdf(&self, owner: u64, handle: u64) -> Result<Bdf, HwError> {
        let dev_index = self.handles.resolve(owner, handle, RIGHT_DEVICE)?;
        Ok(self.devices[dev_index].bdf)
    }

    /// Reserves a non-overlapping virtual range in [`MMIO_WINDOW_BASE`]..[`MMIO_WINDOW_END`]
    /// for `bar_index` of `handle`, returning `(va_base, phys_base, pages)` for the arch
    /// layer to map uncached into `owner`'s address space.
    pub fn prepare_mmio_map(
        &mut self,
        owner: u64,
        handle: u64,
        bar_index: u8,
    ) -> Result<(u64, u64, u64), HwError> {
        if usize::from(bar_index) >= MAX_BARS {
            return Err(HwError::Invalid);
        }
        let dev_index = self.handles.resolve(owner, handle, RIGHT_DEVICE)?;
        if self
            .mmio
            .iter()
            .any(|m| m.owner == owner && m.dev_index == dev_index && m.bar_index == bar_index)
        {
            return Err(HwError::Busy);
        }
        if self.mmio.len() >= MAX_MMIO_MAPPINGS
            || self.owner_mmio_count(owner) >= MAX_MMIO_PER_OWNER
        {
            return Err(HwError::Full);
        }
        let bar = self.devices[dev_index].bars[usize::from(bar_index)].ok_or(HwError::NotFound)?;
        if bar.kind == BarKind::Io || bar.size == 0 {
            return Err(HwError::Invalid);
        }
        if bar.address == 0 || !bar.address.is_multiple_of(PAGE_SIZE) {
            return Err(HwError::Address);
        }
        let pages = bar.size.div_ceil(PAGE_SIZE);
        let byte_len = pages.checked_mul(PAGE_SIZE).ok_or(HwError::Size)?;
        if bar.address.checked_add(byte_len).is_none() {
            return Err(HwError::Address);
        }
        let va_base = allocate_window_va(
            MMIO_WINDOW_BASE,
            MMIO_WINDOW_END,
            pages,
            self.mmio
                .iter()
                .filter(|m| m.owner == owner)
                .map(|m| (m.va_base, m.pages))
                .chain(
                    self.fb_mapping
                        .iter()
                        .filter(|fb| fb.owner == owner)
                        .map(|fb| (fb.va_base, fb.pages)),
                ),
        )?;
        self.mmio.push(MmioMapping {
            owner,
            dev_index,
            bar_index,
            va_base,
            phys_base: bar.address,
            pages,
        });
        Ok((va_base, bar.address, pages))
    }

    /// Reverts a [`Self::prepare_mmio_map`] reservation if arch page-table mapping fails.
    pub fn rollback_mmio_map(&mut self, owner: u64, va_base: u64) {
        if let Some(pos) = self
            .mmio
            .iter()
            .position(|m| m.owner == owner && m.va_base == va_base)
        {
            self.mmio.swap_remove(pos);
        }
    }

    /// Pre-validates `pages` and quotas and computes a non-overlapping virtual base in
    /// [`DMA_WINDOW_BASE`]..[`DMA_WINDOW_END`] without mutating state.
    pub fn reserve_dma(&self, owner: u64, pages: u64) -> Result<u64, HwError> {
        if !dma_pages_valid(pages) {
            return Err(HwError::Size);
        }
        if self.dma.len() >= MAX_DMA_BUFFERS || self.owner_dma_count(owner) >= MAX_DMA_PER_OWNER {
            return Err(HwError::Full);
        }
        allocate_window_va(
            DMA_WINDOW_BASE,
            DMA_WINDOW_END,
            pages,
            self.dma
                .iter()
                .filter(|d| d.owner == owner)
                .map(|d| (d.va_base, d.pages)),
        )
    }

    /// Records a successfully allocated and mapped user DMA buffer for `owner`.
    pub fn commit_dma(
        &mut self,
        owner: u64,
        va_base: u64,
        phys_base: u64,
        pages: u64,
    ) -> Result<(), HwError> {
        if !dma_pages_valid(pages) {
            return Err(HwError::Size);
        }
        if self.dma.len() >= MAX_DMA_BUFFERS || self.owner_dma_count(owner) >= MAX_DMA_PER_OWNER {
            return Err(HwError::Full);
        }
        let byte_len = pages.checked_mul(PAGE_SIZE).ok_or(HwError::Size)?;
        if !va_base.is_multiple_of(PAGE_SIZE)
            || !phys_base.is_multiple_of(PAGE_SIZE)
            || va_base < DMA_WINDOW_BASE
            || phys_base.checked_add(byte_len).is_none()
        {
            return Err(HwError::Address);
        }
        let va_end = va_base.checked_add(byte_len).ok_or(HwError::Address)?;
        if va_end > DMA_WINDOW_END {
            return Err(HwError::Address);
        }
        for existing in &self.dma {
            if existing.owner != owner {
                continue;
            }
            let existing_end = existing.va_base + existing.pages * PAGE_SIZE;
            if va_base < existing_end && va_end > existing.va_base {
                return Err(HwError::Address);
            }
        }
        self.dma.push(DmaMapping {
            owner,
            va_base,
            phys_base,
            pages,
        });
        Ok(())
    }

    /// Releases `owner`'s exclusive claim on `handle` and removes all of its MMIO
    /// BAR mappings for that device.
    ///
    /// Returns `(bdf, mmio_va_pages)`. The caller MUST disable Bus Master on `bdf`
    /// and unmap every `(va_base, pages)` range from `owner`'s address space.
    pub fn release_device(
        &mut self,
        owner: u64,
        handle: u64,
    ) -> Result<(Bdf, Vec<(u64, u64)>), HwError> {
        let dev_index = self.handles.remove(owner, handle)?;
        self.claimed_by[dev_index] = None;

        let mut mmio_ranges = Vec::new();
        let mut index = 0;
        while index < self.mmio.len() {
            if self.mmio[index].owner == owner && self.mmio[index].dev_index == dev_index {
                let removed = self.mmio.swap_remove(index);
                mmio_ranges.push((removed.va_base, removed.pages));
            } else {
                index += 1;
            }
        }
        Ok((self.devices[dev_index].bdf, mmio_ranges))
    }

    /// Releases every PCIe claim, MMIO BAR mapping, and DMA buffer owned by `owner`.
    ///
    /// Returns `(claimed_bdfs, mmio_va_pages, dma_va_phys_pages)`. On process exit or
    /// crash, the caller MUST disable Bus Master on every BDF in `claimed_bdfs`, unmap
    /// every `(va_base, pages)` in `mmio_va_pages`, and unmap+free every
    /// `(va_base, phys_base, pages)` in `dma_va_phys_pages` BEFORE `destroy_user`.
    pub fn close_owner(&mut self, owner: u64) -> OwnerTeardown {
        let mut claimed_bdfs = Vec::new();
        let mut mmio_va_pages = Vec::new();
        while let Some(handle) = self.handles.first(owner) {
            let (bdf, mut ranges) = self
                .release_device(owner, handle)
                .expect("owned live hardware device handle");
            claimed_bdfs.push(bdf);
            mmio_va_pages.append(&mut ranges);
        }

        let mut mmio_idx = 0;
        while mmio_idx < self.mmio.len() {
            if self.mmio[mmio_idx].owner == owner {
                let removed = self.mmio.swap_remove(mmio_idx);
                mmio_va_pages.push((removed.va_base, removed.pages));
            } else {
                mmio_idx += 1;
            }
        }

        if let Some(fb) = self.fb_mapping
            && fb.owner == owner
        {
            self.fb_mapping = None;
            mmio_va_pages.push((fb.va_base, fb.pages));
        }

        let mut dma_va_phys_pages = Vec::new();
        let mut dma_idx = 0;
        while dma_idx < self.dma.len() {
            if self.dma[dma_idx].owner == owner {
                let removed = self.dma.swap_remove(dma_idx);
                dma_va_phys_pages.push((removed.va_base, removed.phys_base, removed.pages));
            } else {
                dma_idx += 1;
            }
        }

        (claimed_bdfs, mmio_va_pages, dma_va_phys_pages)
    }

    /// Live `(claimed_devices, mmio_mappings, dma_buffers)` counts for leak assertions.
    pub fn live_counts(&self) -> (usize, usize, usize) {
        (
            self.handles.count(),
            self.mmio.len() + usize::from(self.fb_mapping.is_some()),
            self.dma.len(),
        )
    }

    fn owner_mmio_count(&self, owner: u64) -> usize {
        self.mmio.iter().filter(|m| m.owner == owner).count()
    }

    fn owner_dma_count(&self, owner: u64) -> usize {
        self.dma.iter().filter(|d| d.owner == owner).count()
    }
}

fn allocate_window_va(
    window_base: u64,
    window_end: u64,
    pages: u64,
    existing: impl Iterator<Item = (u64, u64)> + Clone,
) -> Result<u64, HwError> {
    let byte_len = pages.checked_mul(PAGE_SIZE).ok_or(HwError::Size)?;
    let mut candidate = window_base;
    loop {
        let end = candidate.checked_add(byte_len).ok_or(HwError::Address)?;
        if end > window_end {
            return Err(HwError::Address);
        }
        let mut conflict_end: Option<u64> = None;
        for (base, mapped_pages) in existing.clone() {
            let mapped_end = base + mapped_pages * PAGE_SIZE;
            if candidate < mapped_end && end > base {
                conflict_end = Some(conflict_end.map_or(mapped_end, |cur| cur.max(mapped_end)));
            }
        }
        match conflict_end {
            Some(next) => candidate = next,
            None => return Ok(candidate),
        }
    }
}
