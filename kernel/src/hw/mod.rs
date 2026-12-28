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
    BAR_IO, BAR_MEM32, BAR_MEM64, BAR_NONE, FramebufferInfo, IRQ_HANDLE_DOMAIN, MAX_BARS,
    MAX_MSIX_VECTORS, MAX_VIRTIO_CAPS, PCI_MATCH_CLASS, PciBarInfo, PciDeviceInfo, PciListEntry,
    VirtioCapInfo, dma_pages_valid,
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
pub const MAX_DMA_BUFFERS: usize = 192;
/// Maximum active user DMA buffers per process (accommodates FullHD 1920x1200 GPU backing chunks).
pub const MAX_DMA_PER_OWNER: usize = 64;

const HANDLE_DOMAIN: u8 = 3;
const RIGHT_DEVICE: u8 = 1;
const RIGHT_IRQ: u8 = 1;
const MAX_IRQS_PER_OWNER: usize = 16;
const MSIX_ENTRY_BYTES: u64 = 16;
/// First IDT vector reserved for Ring-3 PCIe MSI-X interrupts (`64..=95`).
pub const VECTOR_MSIX_BASE: u8 = 64;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IrqBinding {
    owner: u64,
    dev_index: usize,
    entry_index: u16,
    msix_cap_offset: u8,
    vector_slot: u8,
    acked_count: u64,
}

/// Hardware parameters returned by [`HwTable::prepare_irq_bind`] for the arch layer
/// to program the device's MSI-X table entry and enable MSI-X in PCIe config space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsixBindPlan {
    pub irq_handle: u64,
    pub bdf: Bdf,
    pub msix_cap_offset: u8,
    pub entry_phys: u64,
    pub vector: u8,
    pub vector_slot: u8,
}

/// MSI-X teardown record: `(bdf, msix_cap_offset, vector_slot)`.
pub type IrqTeardown = (Bdf, u8, u8);

/// Pure owner of enumerated PCIe devices, exclusive Ring-3 device claims,
/// user MMIO BAR windows, user DMA buffer windows, MSI-X IRQ bindings,
/// and exclusive GOP framebuffer access.
pub struct HwTable {
    devices: Vec<PciDevice>,
    claimed_by: Vec<Option<u64>>,
    handles: crate::handles::Table<usize, MAX_CLAIMS, CLAIMS_PER_OWNER>,
    irq_handles: crate::handles::Table<usize, MAX_MSIX_VECTORS, MAX_IRQS_PER_OWNER>,
    irqs: Vec<Option<IrqBinding>>,
    vector_used: [bool; MAX_MSIX_VECTORS],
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

/// Per-owner hardware teardown lists:
/// `(claimed_bdfs, irq_teardowns, mmio_va_pages, dma_va_phys_pages)`.
pub type OwnerTeardown = (
    Vec<Bdf>,
    Vec<IrqTeardown>,
    Vec<(u64, u64)>,
    Vec<(u64, u64, u64)>,
);

/// Outcome of releasing a claimed PCIe device: `(bdf, irq_teardowns, mmio_va_pages)`.
pub type DeviceRelease = (Bdf, Vec<IrqTeardown>, Vec<(u64, u64)>);

impl HwTable {
    pub const fn new() -> Self {
        Self {
            devices: Vec::new(),
            claimed_by: Vec::new(),
            handles: crate::handles::Table::new(HANDLE_DOMAIN, RIGHT_DEVICE, 0),
            irq_handles: crate::handles::Table::new(IRQ_HANDLE_DOMAIN, RIGHT_IRQ, 0),
            irqs: Vec::new(),
            vector_used: [false; MAX_MSIX_VECTORS],
            mmio: Vec::new(),
            dma: Vec::new(),
            framebuffer: None,
            fb_mapping: None,
        }
    }

    /// True iff `handle` carries the domain-4 MSI-X IRQ handle tag.
    pub const fn is_irq_handle(handle: u64) -> bool {
        ((handle >> 56) as u8) == IRQ_HANDLE_DOMAIN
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
    /// `(va_base, phys_base, pages)` for the arch layer to map write-combining.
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

    /// Returns a fixed-size telemetry summary for every discovered PCIe device,
    /// including BAR0 metadata and whether a Ring-3 driver currently holds a claim.
    pub fn pci_list_entries(&self) -> Vec<PciListEntry> {
        self.devices
            .iter()
            .enumerate()
            .map(|(idx, dev)| {
                let (bar0_kind, bar0_addr, bar0_size) = match dev.bars[0] {
                    Some(bar) => (
                        match bar.kind {
                            BarKind::Memory32 => BAR_MEM32,
                            BarKind::Memory64 => BAR_MEM64,
                            BarKind::Io => BAR_IO,
                        },
                        bar.address,
                        bar.size,
                    ),
                    None => (BAR_NONE, 0, 0),
                };
                let claimed = u8::from(self.claimed_by.get(idx).copied().flatten().is_some());
                PciListEntry {
                    bus: dev.bdf.bus,
                    device: dev.bdf.device,
                    function: dev.bdf.function,
                    class: dev.class,
                    subclass: dev.subclass,
                    prog_if: dev.prog_if,
                    revision: dev.revision,
                    bar0_kind,
                    vendor_id: dev.vendor_id,
                    device_id: dev.device_id,
                    claimed,
                    bar0_addr,
                    bar0_size,
                }
            })
            .collect()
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

    /// Allocates a free IDT MSI-X vector slot (`0..MAX_MSIX_VECTORS`) and domain-4
    /// `irq_handle` for `(dev_handle, entry_index)`, validating the device's MSI-X
    /// capability and table BAR bounds.
    pub fn prepare_irq_bind(
        &mut self,
        owner: u64,
        dev_handle: u64,
        entry_index: u16,
    ) -> Result<MsixBindPlan, HwError> {
        let dev_index = self.handles.resolve(owner, dev_handle, RIGHT_DEVICE)?;
        let dev = &self.devices[dev_index];
        let msix = dev.msix.ok_or(HwError::NotFound)?;
        if entry_index >= msix.table_size {
            return Err(HwError::Invalid);
        }
        if self
            .irqs
            .iter()
            .flatten()
            .any(|binding| binding.dev_index == dev_index && binding.entry_index == entry_index)
        {
            return Err(HwError::Busy);
        }
        if usize::from(msix.table_bar) >= MAX_BARS {
            return Err(HwError::Invalid);
        }
        let bar = dev.bars[usize::from(msix.table_bar)].ok_or(HwError::NotFound)?;
        if bar.kind == BarKind::Io || bar.address == 0 || bar.size == 0 {
            return Err(HwError::Invalid);
        }
        let entry_rel = u64::from(msix.table_offset)
            .checked_add(u64::from(entry_index).saturating_mul(MSIX_ENTRY_BYTES))
            .ok_or(HwError::Address)?;
        let entry_end = entry_rel
            .checked_add(MSIX_ENTRY_BYTES)
            .ok_or(HwError::Address)?;
        if entry_end > bar.size {
            return Err(HwError::Address);
        }
        let entry_phys = bar.address.checked_add(entry_rel).ok_or(HwError::Address)?;

        let vector_slot = self
            .vector_used
            .iter()
            .position(|used| !*used)
            .ok_or(HwError::Full)?;

        let irq_slot = match self.irqs.iter().position(Option::is_none) {
            Some(pos) => pos,
            None => {
                let pos = self.irqs.len();
                self.irqs.push(None);
                pos
            }
        };
        let irq_handle = self.irq_handles.grant(owner, irq_slot, RIGHT_IRQ)?;
        self.vector_used[vector_slot] = true;
        self.irqs[irq_slot] = Some(IrqBinding {
            owner,
            dev_index,
            entry_index,
            msix_cap_offset: msix.cap_offset,
            vector_slot: vector_slot as u8,
            acked_count: 0,
        });

        Ok(MsixBindPlan {
            irq_handle,
            bdf: dev.bdf,
            msix_cap_offset: msix.cap_offset,
            entry_phys,
            vector: VECTOR_MSIX_BASE + vector_slot as u8,
            vector_slot: vector_slot as u8,
        })
    }

    /// Reverts a [`Self::prepare_irq_bind`] allocation if arch MSI-X programming fails.
    pub fn rollback_irq_bind(&mut self, owner: u64, irq_handle: u64) {
        if let Ok(irq_slot) = self.irq_handles.remove(owner, irq_handle)
            && let Some(binding) = self.irqs.get_mut(irq_slot).and_then(Option::take)
        {
            self.vector_used[usize::from(binding.vector_slot)] = false;
        }
    }

    /// Resolves `irq_handle` owned by `owner` to `(vector_slot, acked_count)`.
    pub fn resolve_irq(&self, owner: u64, irq_handle: u64) -> Result<(u8, u64), HwError> {
        let irq_slot = self.irq_handles.resolve(owner, irq_handle, RIGHT_IRQ)?;
        let binding = self
            .irqs
            .get(irq_slot)
            .and_then(|entry| *entry)
            .ok_or(HwError::NotFound)?;
        Ok((binding.vector_slot, binding.acked_count))
    }

    /// Consumes all hardware interrupts observed up to `observed_total` for `irq_handle`,
    /// returning the newly acknowledged count.
    pub fn ack_irq(
        &mut self,
        owner: u64,
        irq_handle: u64,
        observed_total: u64,
    ) -> Result<u64, HwError> {
        let irq_slot = self.irq_handles.resolve(owner, irq_handle, RIGHT_IRQ)?;
        let binding = self
            .irqs
            .get_mut(irq_slot)
            .and_then(Option::as_mut)
            .ok_or(HwError::NotFound)?;
        let delta = observed_total.saturating_sub(binding.acked_count);
        binding.acked_count = observed_total;
        Ok(delta)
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

    /// Releases `owner`'s exclusive claim on `handle` and removes all of its MSI-X
    /// IRQ bindings and MMIO BAR mappings for that device.
    ///
    /// Returns `(bdf, irq_teardowns, mmio_va_pages)`. The caller MUST disable MSI-X
    /// and Bus Master on `bdf`, reset each freed vector slot, and unmap every
    /// `(va_base, pages)` range from `owner`'s address space.
    pub fn release_device(&mut self, owner: u64, handle: u64) -> Result<DeviceRelease, HwError> {
        let dev_index = self.handles.remove(owner, handle)?;
        self.claimed_by[dev_index] = None;

        let irq_teardowns = self.revoke_device_irqs(owner, dev_index);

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
        Ok((self.devices[dev_index].bdf, irq_teardowns, mmio_ranges))
    }

    fn revoke_device_irqs(&mut self, owner: u64, dev_index: usize) -> Vec<IrqTeardown> {
        let mut torn_down = Vec::new();
        let mut to_remove = Vec::new();
        for (slot, entry) in self.irqs.iter().enumerate() {
            if let Some(binding) = entry
                && binding.owner == owner
                && binding.dev_index == dev_index
            {
                to_remove.push(slot);
            }
        }
        for slot in to_remove {
            if let Some(binding) = self.irqs[slot].take() {
                self.vector_used[usize::from(binding.vector_slot)] = false;
                torn_down.push((
                    self.devices[dev_index].bdf,
                    binding.msix_cap_offset,
                    binding.vector_slot,
                ));
            }
            // Remove matching handle entry from `irq_handles`.
            let _ = self.irq_handles.remove_by_object(owner, slot);
        }
        torn_down
    }

    /// Releases every PCIe claim, MSI-X IRQ binding, MMIO BAR mapping, and DMA buffer
    /// owned by `owner`.
    ///
    /// Returns `(claimed_bdfs, irq_teardowns, mmio_va_pages, dma_va_phys_pages)`. On process
    /// exit or crash, the caller MUST disable MSI-X and Bus Master first, unmap every
    /// `(va_base, pages)` in `mmio_va_pages`, and unmap+free every `(va_base, phys_base, pages)`
    /// in `dma_va_phys_pages` BEFORE `destroy_user`.
    pub fn close_owner(&mut self, owner: u64) -> OwnerTeardown {
        let mut claimed_bdfs = Vec::new();
        let mut irq_teardowns = Vec::new();
        let mut mmio_va_pages = Vec::new();
        while let Some(handle) = self.handles.first(owner) {
            let (bdf, mut irqs, mut ranges) = self
                .release_device(owner, handle)
                .expect("owned live hardware device handle");
            claimed_bdfs.push(bdf);
            irq_teardowns.append(&mut irqs);
            mmio_va_pages.append(&mut ranges);
        }
        // Defensively drain any orphaned IRQ handles belonging to `owner`.
        while let Some(irq_handle) = self.irq_handles.first(owner) {
            if let Ok(irq_slot) = self.irq_handles.remove(owner, irq_handle)
                && let Some(binding) = self.irqs.get_mut(irq_slot).and_then(Option::take)
            {
                self.vector_used[usize::from(binding.vector_slot)] = false;
                irq_teardowns.push((
                    self.devices[binding.dev_index].bdf,
                    binding.msix_cap_offset,
                    binding.vector_slot,
                ));
            }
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

        (
            claimed_bdfs,
            irq_teardowns,
            mmio_va_pages,
            dma_va_phys_pages,
        )
    }

    /// Live `(claimed_devices_and_irqs, mmio_mappings, dma_buffers)` counts for leak assertions.
    pub fn live_counts(&self) -> (usize, usize, usize) {
        (
            self.handles.count() + self.irq_handles.count(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pci::Bar;

    fn sample_device(
        bdf: Bdf,
        vendor_id: u16,
        device_id: u16,
        class: u8,
        subclass: u8,
        bar0: Option<Bar>,
    ) -> PciDevice {
        let mut bars = [None; 6];
        bars[0] = bar0;
        PciDevice {
            bdf,
            vendor_id,
            device_id,
            class,
            subclass,
            prog_if: 0x02,
            revision: 0x01,
            header_type: 0,
            interrupt_line: 10,
            interrupt_pin: 1,
            bars,
            virtio_caps: Vec::new(),
            msix: None,
            msi: None,
        }
    }

    #[test]
    fn pci_list_entries_reports_all_devices_bar0_and_live_claim_status() {
        let mut table = HwTable::new();
        assert!(table.pci_list_entries().is_empty());

        table.register_devices(vec![
            sample_device(
                Bdf {
                    bus: 0,
                    device: 0,
                    function: 0,
                },
                0x8086,
                0x29c0,
                0x06,
                0x00,
                None,
            ),
            sample_device(
                Bdf {
                    bus: 0,
                    device: 4,
                    function: 0,
                },
                0x144d,
                0xa808,
                0x01,
                0x08,
                Some(Bar {
                    index: 0,
                    kind: BarKind::Memory64,
                    address: 0xfe02_0000,
                    size: 0x4000,
                    prefetchable: false,
                }),
            ),
        ]);

        let before = table.pci_list_entries();
        assert_eq!(before.len(), 2);
        assert_eq!(before[0].vendor_id, 0x8086);
        assert_eq!(before[0].bar0_kind, BAR_NONE);
        assert_eq!(before[0].bar0_addr, 0);
        assert_eq!(before[0].bar0_size, 0);
        assert_eq!(before[0].claimed, 0);

        assert_eq!(before[1].bus, 0);
        assert_eq!(before[1].device, 4);
        assert_eq!(before[1].class, 0x01);
        assert_eq!(before[1].subclass, 0x08);
        assert_eq!(before[1].prog_if, 0x02);
        assert_eq!(before[1].revision, 0x01);
        assert_eq!(before[1].bar0_kind, BAR_MEM64);
        assert_eq!(before[1].bar0_addr, 0xfe02_0000);
        assert_eq!(before[1].bar0_size, 0x4000);
        assert_eq!(before[1].claimed, 0);

        let handle = table.find_and_claim(7, 0x144d, 0xa808, 0).unwrap();
        let claimed = table.pci_list_entries();
        assert_eq!(claimed[0].claimed, 0);
        assert_eq!(claimed[1].claimed, 1);

        table.release_device(7, handle).unwrap();
        let released = table.pci_list_entries();
        assert_eq!(released[1].claimed, 0);
    }
}
