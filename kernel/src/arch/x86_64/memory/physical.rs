// SPDX-License-Identifier: Apache-2.0
use super::{BootMemory, Error, bootstrap};
use core::sync::atomic::{AtomicBool, Ordering};
use rustic_kernel::{
    boot::validate_map,
    memory::{FrameAllocator, FrameError, PAGE_SIZE, canonical},
};

/// Upper ceiling for physical RAM managed by the dynamic HHDM-backed frame bitmaps
/// (256 GiB = 67,108,864 4 KiB frames, requiring at most 16 MiB for both bitmaps).
pub(super) const MAX_PHYS_LIMIT: u64 = 256 << 30;
/// Minimum physical span covered by the bitmaps so small VMs always have clean
/// page-aligned bitmap geometry (64 MiB -> 4 KiB total across both bitmaps).
const MIN_PHYS_LIMIT: u64 = 64 << 20;
/// Low 1 MiB reserved for firmware/BIOS/legacy regions before placing bitmaps.
const LOW_RESERVED_END: u64 = 1024 * 1024;

static TAKEN: AtomicBool = AtomicBool::new(false);

pub(super) struct Physical {
    pub(super) frames: FrameAllocator<'static>,
    pub(super) hhdm: u64,
}

impl Physical {
    pub(super) fn initialize(
        layout: BootMemory,
        entries: impl Iterator<Item = (u64, u64, bool)> + Clone,
    ) -> Result<Self, Error> {
        if layout.hhdm < 0xffff_8000_0000_0000 || !layout.hhdm.is_multiple_of(PAGE_SIZE) {
            return Err(Error::InvalidAddress);
        }
        let (start, end) = bootstrap::image_range();
        let img_len = end
            .checked_sub(start)
            .filter(|&len| len > 0)
            .ok_or(Error::InvalidAddress)?;
        if layout.virtual_base != start
            || !layout.physical_base.is_multiple_of(PAGE_SIZE)
            || layout
                .physical_base
                .checked_add(img_len)
                .is_none_or(|img_end| img_end > MAX_PHYS_LIMIT)
        {
            return Err(Error::InvalidAddress);
        }

        validate_map(entries.clone()).map_err(|_| Error::Frames(FrameError::InvalidMap))?;

        let mut max_usable_end: u64 = 0;
        for (base, length, usable) in entries.clone() {
            if !usable {
                continue;
            }
            let region_end = base
                .checked_add(length)
                .ok_or(Error::Frames(FrameError::InvalidMap))?;
            if region_end > max_usable_end {
                max_usable_end = region_end;
            }
        }
        if max_usable_end == 0 {
            return Err(Error::Frames(FrameError::InvalidMap));
        }
        if max_usable_end > MAX_PHYS_LIMIT {
            return Err(Error::Frames(FrameError::AddressLimit));
        }

        let covered_end = max_usable_end.max(MIN_PHYS_LIMIT);
        let words_u64 = covered_end.div_ceil(PAGE_SIZE * 64);
        let limit_bytes = words_u64
            .checked_mul(PAGE_SIZE * 64)
            .filter(|&bytes| bytes <= MAX_PHYS_LIMIT)
            .ok_or(Error::InvalidAddress)?;
        if layout
            .hhdm
            .checked_add(limit_bytes)
            .is_none_or(|hhdm_end| !canonical(hhdm_end))
        {
            return Err(Error::InvalidAddress);
        }

        let words = usize::try_from(words_u64).map_err(|_| Error::InvalidAddress)?;
        let bitmap_bytes = words_u64
            .checked_mul(16)
            .and_then(|bytes| bytes.checked_next_multiple_of(PAGE_SIZE))
            .ok_or(Error::InvalidAddress)?;
        let bitmap_phys = FrameAllocator::find_usable_region(
            entries.clone(),
            LOW_RESERVED_END,
            bitmap_bytes,
            layout.physical_base,
            img_len,
        )
        .ok_or(Error::Frames(FrameError::Exhausted))?;
        let bitmap_va = layout
            .hhdm
            .checked_add(bitmap_phys)
            .filter(|&va| va.checked_add(bitmap_bytes).is_some_and(canonical))
            .ok_or(Error::InvalidAddress)?;

        if TAKEN.swap(true, Ordering::AcqRel) {
            return Err(Error::AlreadyInitialized);
        }

        // SAFETY: Unique bootstrap owner (`TAKEN` enforces single initialization).
        // `[bitmap_phys, bitmap_phys + bitmap_bytes)` lies wholly inside a validated
        // usable RAM region >= 1 MiB, disjoint from the kernel image, page-aligned,
        // and mapped RW/NX in Limine's HHDM. Zeroing initializes the backing storage
        // before slicing two disjoint `&'static mut [u64]` arrays whose pages are
        // immediately reserved out of `frames` and never escape this owner.
        let (managed, allocated) = unsafe {
            let base_ptr = bitmap_va as *mut u8;
            base_ptr.write_bytes(0, bitmap_bytes as usize);
            let words_ptr = base_ptr.cast::<u64>();
            let managed = core::slice::from_raw_parts_mut(words_ptr, words);
            let allocated = core::slice::from_raw_parts_mut(words_ptr.add(words), words);
            (managed, allocated)
        };
        let mut frames = FrameAllocator::new(managed, allocated)?;
        frames.import(entries)?;
        frames.reserve(0, LOW_RESERVED_END)?;
        frames.reserve(bitmap_phys, bitmap_bytes)?;
        frames.reserve(layout.physical_base, img_len)?;
        Ok(Self {
            frames,
            hhdm: layout.hhdm,
        })
    }

    /// Addresses originate in trusted loader tables or this allocator, never users.
    fn pointer(&self, address: u64) -> *mut u64 {
        assert!(
            address < MAX_PHYS_LIMIT
                && address.is_multiple_of(PAGE_SIZE)
                && self.hhdm.checked_add(address).is_some_and(canonical)
        );
        (self.hhdm + address) as *mut u64
    }

    pub(super) fn allocate_zeroed(&mut self) -> Result<u64, Error> {
        let frame = self.frames.allocate()?;
        // SAFETY: Newly owned full RAM page, mapped in HHDM, no live aliases or
        // references to its contents. Zero before exposing to another address space.
        unsafe {
            self.pointer(frame)
                .cast::<u8>()
                .write_bytes(0, PAGE_SIZE as usize);
        }
        Ok(frame)
    }

    pub(super) fn read(&self, table: u64, index: usize) -> u64 {
        assert!(index < 512);
        // SAFETY: Validated/trusted resident page-table RAM; index remains within
        // this page. Volatile raw access creates no Rust references to CPU tables.
        unsafe { self.pointer(table).add(index).read_volatile() }
    }

    pub(super) fn write(&mut self, table: u64, index: usize, value: u64) {
        assert!(index < 512 && self.frames.is_allocated(table));
        // SAFETY: Unique manager owns this allocated page. Aligned entry writes;
        // hardware may set A/D, but no second software writer or IRQ allocator exists.
        unsafe {
            self.pointer(table).add(index).write_volatile(value);
        }
    }

    pub(super) fn release(&mut self, frame: u64) -> Result<(), Error> {
        self.frames.release(frame).map_err(Into::into)
    }

    pub(super) fn initialize_bytes(&mut self, frame: u64, offset: usize, data: &[u8]) {
        assert!(self.frames.is_allocated(frame));
        assert!(
            offset
                .checked_add(data.len())
                .is_some_and(|end| end <= PAGE_SIZE as usize)
        );
        // SAFETY: Owner holds an allocated page in an inactive user root. No user
        // runs, IRQ/DMA never access these bytes, no data references escape,
        // source is disjoint kernel bytes, and the checked interval fits.
        unsafe {
            core::ptr::copy_nonoverlapping(
                data.as_ptr(),
                self.pointer(frame).cast::<u8>().add(offset),
                data.len(),
            )
        }
    }

    pub(super) fn empty(&self, table: u64) -> bool {
        (0..512).all(|index| self.read(table, index) == 0)
    }
    pub(super) fn read_bytes(&self, frame: u64, offset: usize, data: &mut [u8]) {
        assert!(self.frames.is_allocated(frame));
        assert!(
            offset
                .checked_add(data.len())
                .is_some_and(|end| end <= PAGE_SIZE as usize)
        );
        // SAFETY: Quiescent owned user page, validated full interval, resident HHDM;
        // output is disjoint kernel storage. No user or DMA can mutate it here.
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.pointer(frame).cast::<u8>().add(offset),
                data.as_mut_ptr(),
                data.len(),
            )
        }
    }
}
