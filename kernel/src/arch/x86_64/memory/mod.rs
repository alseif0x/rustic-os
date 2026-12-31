// SPDX-License-Identifier: Apache-2.0
//! R0 memory owner. Physical bookkeeping, table mechanics and fixtures stay separate.
mod bootstrap;
mod copy;
mod dma;
pub(crate) use dma::DmaRegion;
mod cpu;
#[allow(unused_imports)]
pub(crate) use cpu::CpuHardening;
pub(crate) use cpu::hardening_status;
pub(crate) use cpu::{pat_programmed, program_pat};
mod kheap;
mod mmio;
mod physical;
mod space;
mod tables;
mod tests;
mod user;
mod vmo;

pub(crate) use user::{UserSpace, run_user_raw};

use core::marker::PhantomData;
use physical::Physical;
use rustic_kernel::boot::validate_map;
use rustic_kernel::memory::{FrameError, PAGE_SIZE, kheap::Stats as KernelHeapStats};
use space::AddressSpace;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Error {
    Frames(FrameError),
    InvalidAddress,
    AlreadyMapped,
    NotMapped,
    WritableExecutable,
    CorruptTable,
    ActiveSpace,
    UnsupportedCpu,
    AlreadyInitialized,
}

impl From<FrameError> for Error {
    fn from(value: FrameError) -> Self {
        Self::Frames(value)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct BootMemory {
    pub(crate) hhdm: u64,
    pub(crate) physical_base: u64,
    pub(crate) virtual_base: u64,
}

pub(crate) struct Memory {
    physical: Physical,
    kernel: AddressSpace,
    layout: BootMemory,
    /// Bump cursor for uncached kernel MMIO mappings in PML4 slot 480.
    mmio_next: u64,
    /// Firmware-reported usable bytes, kept for the boot report so the managed
    /// count and the amount left reserved can be compared truthfully.
    usable: u64,
    _local: PhantomData<*mut ()>,
}

impl Memory {
    pub(crate) fn initialize(
        layout: BootMemory,
        entries: impl Iterator<Item = (u64, u64, bool)> + Clone,
    ) -> Result<Self, Error> {
        // The validated summary supplies usable bytes with checked arithmetic, so
        // the report never sums raw firmware lengths itself.
        let usable = validate_map(entries.clone())
            .map_err(|_| Error::Frames(FrameError::InvalidMap))?
            .usable_bytes;
        let mut physical = Physical::initialize(layout, entries)?;
        let kernel = bootstrap::build(&mut physical, layout)?;
        // SAFETY: Bootstrap copied all needed higher-half mappings, made executable
        // text accessible, and kept the current stack/IDT/TSS mapped. One CPU only.
        unsafe {
            kernel.activate()?;
        }
        Ok(Self {
            physical,
            kernel,
            layout,
            mmio_next: mmio::KERNEL_MMIO_BASE,
            usable,
            _local: PhantomData,
        })
    }

    pub(crate) fn kernel_root(&self) -> u64 {
        self.kernel.root()
    }

    pub(crate) fn hhdm(&self) -> u64 {
        self.layout.hhdm
    }

    pub(crate) fn address_limit_bytes(&self) -> u64 {
        self.physical.frames.address_limit()
    }

    pub(crate) fn usable_bytes(&self) -> u64 {
        self.usable
    }

    pub(crate) fn total_frames(&self) -> usize {
        self.physical.frames.total_count()
    }

    pub(crate) fn emergency_reserve_frames(&self) -> usize {
        self.physical.frames.emergency_reserve_frames()
    }

    pub(crate) fn pressure_level(&self) -> u64 {
        self.physical.frames.pressure_level()
    }

    pub(crate) fn reserve_replenished(&self) -> bool {
        self.physical.frames.reserve_replenished()
    }

    /// Allocates one zeroed physical RAM frame (used by Intel VT-d IOMMU SLPT management).
    pub(crate) fn alloc_zeroed_frame(&mut self) -> Result<u64, Error> {
        let phys = self.physical.frames.allocate()?;
        let ptr = (self.physical.hhdm + phys) as *mut u8;
        // SAFETY: Newly allocated RAM frame owned by caller, mapped RW/NX in HHDM with no aliases.
        unsafe {
            ptr.write_bytes(0, PAGE_SIZE as usize);
        }
        Ok(phys)
    }

    /// Returns one previously allocated RAM frame back to the physical allocator.
    pub(crate) fn free_frame(&mut self, phys: u64) {
        self.physical
            .release(phys)
            .expect("owned kernel table frame");
    }

    pub(crate) fn verify(&mut self) {
        tests::verify(self);
    }
    pub(crate) fn verify_frame_budget(&mut self, remaining: usize, test: impl FnOnce(&mut Self)) {
        tests::with_free_frames(self, remaining, test);
    }
    pub(crate) fn fault(&mut self, mode: rustic_kernel::boot::BootMode) -> ! {
        tests::fault(self, mode)
    }

    /// Expands the global kernel heap by `pages` zeroed HHDM-mapped frames
    /// (up to 64 MiB total across calls). Atomic on frame exhaustion or bounds
    /// refusal: on error, every frame acquired by this call is returned.
    ///
    /// Falls back to smaller contiguous runs (halving down to 16 pages = 64 KiB)
    /// when long-uptime physical RAM fragmentation prevents a 128-page contiguous run.
    pub(crate) fn grow_kernel_heap(&mut self, pages: usize) -> Result<usize, Error> {
        const MAX_CHUNKS: usize = 128;
        const MIN_FALLBACK_PAGES: usize = 16;
        if pages == 0 {
            return Err(Error::Frames(FrameError::InvalidRange));
        }
        let bytes = pages
            .checked_mul(PAGE_SIZE as usize)
            .ok_or(Error::Frames(FrameError::InvalidRange))?;
        let min_chunks = pages.div_ceil(kheap::MAX_CONTIGUOUS_PAGES);
        if min_chunks > MAX_CHUNKS || !kheap::can_expand(min_chunks, bytes) {
            return Err(Error::Frames(FrameError::InvalidRange));
        }
        let mut chunks = [(0u64, 0usize); MAX_CHUNKS];
        let mut allocated = 0usize;
        let mut remaining = pages;
        let mut max_take = kheap::MAX_CONTIGUOUS_PAGES;
        while remaining > 0 {
            let mut take = remaining.min(max_take);
            loop {
                if allocated >= MAX_CHUNKS
                    || !kheap::can_expand(allocated + remaining.div_ceil(take), bytes)
                {
                    rollback_heap_chunks(&mut self.physical, &chunks[..allocated]);
                    return Err(Error::Frames(FrameError::InvalidRange));
                }
                match self
                    .physical
                    .frames
                    .allocate_contiguous_bounded(take, kheap::MAX_CONTIGUOUS_PAGES)
                {
                    Ok(physical) => {
                        chunks[allocated] = (physical, take);
                        allocated += 1;
                        remaining -= take;
                        break;
                    }
                    Err(FrameError::Exhausted) if take > MIN_FALLBACK_PAGES => {
                        take = (take / 2).max(MIN_FALLBACK_PAGES);
                        max_take = take;
                    }
                    Err(error) => {
                        rollback_heap_chunks(&mut self.physical, &chunks[..allocated]);
                        return Err(error.into());
                    }
                }
            }
        }
        let mut added = 0;
        for &(physical, count) in &chunks[..allocated] {
            let chunk_bytes = count * PAGE_SIZE as usize;
            let ptr = (self.physical.hhdm + physical) as *mut u8;
            // SAFETY: Newly allocated contiguous RAM frames wholly mapped RW/NX
            // in HHDM with no live aliases. Zeroing initializes all bytes before
            // permanently transferring ownership to the global kernel heap.
            unsafe {
                ptr.write_bytes(0, chunk_bytes);
                added += kheap::expand(ptr, chunk_bytes)
                    .expect("prechecked kernel heap expansion capacity");
            }
        }
        Ok(added)
    }

    pub(crate) fn kernel_heap_stats(&self) -> KernelHeapStats {
        kheap::stats()
    }

    /// Enables lock-order-safe out-of-lock dynamic kernel heap growth for interactive
    /// sessions (`Shell` / `Rbus` / `Net` / `Desktop`).
    pub(crate) fn enable_dynamic_kheap_growth(&self) {
        kheap::enable_dynamic_growth();
    }

    /// Fast lock-free check used on the SMP scheduler exit path to decide whether to
    /// acquire `MEM_LOCK (5)` and expand the kernel heap.
    #[inline]
    pub(crate) fn kheap_needs_growth() -> bool {
        kheap::needs_growth()
    }

    /// Expands the kernel heap by `kheap::DYNAMIC_GROW_PAGES` (2 MiB) when free heap
    /// space has fallen below `kheap::LOW_WATER_BYTES` and physical RAM remains well
    /// above the emergency reserve. Returns newly added bytes (or 0 if skipped/capped).
    pub(crate) fn maybe_grow_kernel_heap(&mut self) -> usize {
        if !kheap::needs_growth() {
            return 0;
        }
        kheap::clear_growth_hint();
        if self.kernel_heap_stats().free >= kheap::LOW_WATER_BYTES {
            return 0;
        }
        let safe_floor = self
            .emergency_reserve_frames()
            .saturating_add(kheap::DYNAMIC_GROW_PAGES.saturating_mul(4));
        if self.free_frames() < safe_floor {
            return 0;
        }
        self.grow_kernel_heap(kheap::DYNAMIC_GROW_PAGES)
            .unwrap_or(0)
    }
}

fn rollback_heap_chunks(physical: &mut Physical, chunks: &[(u64, usize)]) {
    for &(base, count) in chunks {
        for page in 0..count {
            physical
                .release(base + page as u64 * PAGE_SIZE)
                .expect("rollback kernel heap frame");
        }
    }
}
