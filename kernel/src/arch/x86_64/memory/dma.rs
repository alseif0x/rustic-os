// SPDX-License-Identifier: Apache-2.0
//! Owned coherent R0 RAM. Raw volatile access never creates references to DMA bytes.
use super::{Error, Memory, UserSpace, user};
use core::marker::PhantomData;
use rustic_kernel::memory::{FrameError, PAGE_SIZE, PagePermissions};
pub(crate) struct DmaRegion {
    physical: u64,
    virtual_base: u64,
    pages: usize,
    _local: PhantomData<*mut ()>,
}
impl Memory {
    pub(crate) fn allocate_dma(&mut self, pages: usize) -> Result<DmaRegion, Error> {
        let physical = self.physical.frames.allocate_contiguous(pages)?;
        let virtual_base = self.physical.hhdm + physical;
        // SAFETY: Newly allocated contiguous RAM, wholly mapped RW/NX in HHDM.
        // No device knows these addresses yet; no references or live aliases exist.
        unsafe {
            (virtual_base as *mut u8).write_bytes(0, pages * 4096);
        }
        if crate::arch::iommu::map_dma_range(self, physical, pages as u64).is_err() {
            for page in 0..pages {
                self.physical
                    .release(physical + page as u64 * 4096)
                    .expect("rollback DMA frame");
            }
            return Err(Error::Frames(FrameError::Exhausted));
        }
        Ok(DmaRegion {
            physical,
            virtual_base,
            pages,
            _local: PhantomData,
        })
    }
    /// Caller must confirm reset completion; CPU/device may no longer access the region.
    pub(crate) unsafe fn release_dma(&mut self, region: DmaRegion) {
        crate::arch::iommu::unmap_dma_range(self, region.physical, region.pages as u64);
        for page in 0..region.pages {
            self.physical
                .release(region.physical + page as u64 * 4096)
                .expect("owned DMA frame");
        }
    }

    /// Allocates `pages` (`1..=64`) contiguous zeroed physical frames, maps them
    /// read-write, non-executable into an inactive `UserSpace` at `va_base`, and
    /// maps them exclusively into `owner`'s isolated Intel VT-d driver domain.
    /// Atomic on error: any installed PTEs are unmapped and all frames are released.
    pub(crate) fn alloc_user_dma_for_owner(
        &mut self,
        owner: u64,
        space: &mut UserSpace,
        va_base: u64,
        pages: u64,
    ) -> Result<u64, Error> {
        if space.inner.is_active() {
            return Err(Error::InvalidAddress);
        }
        if !rustic_abi::hw::dma_pages_valid(pages) {
            return Err(Error::Frames(FrameError::InvalidRange));
        }
        // Pre-validate virtual endpoints before taking contiguous physical frames.
        let _ = user::page_of(va_base, 0)?;
        let _ = user::page_of(va_base, pages - 1)?;

        let phys_base = self
            .physical
            .frames
            .allocate_contiguous_bounded(pages as usize, rustic_abi::hw::MAX_DMA_PAGES as usize)?;
        let byte_len = (pages as usize) * (PAGE_SIZE as usize);
        let hhdm_ptr = (self.physical.hhdm + phys_base) as *mut u8;
        // SAFETY: Newly allocated contiguous RAM frames wholly mapped RW/NX in HHDM
        // with no live aliases or references. Zeroing initializes every byte before
        // exposing the buffer to Ring 3 or any DMA-capable PCIe device.
        unsafe {
            hhdm_ptr.write_bytes(0, byte_len);
        }

        let permissions = PagePermissions {
            writable: true,
            executable: false,
            user: true,
        };
        let mut mapped = 0u64;
        let result = (|| {
            while mapped < pages {
                let page = user::page_of(va_base, mapped)?;
                space.inner.map_existing_frame(
                    &mut self.physical,
                    page,
                    phys_base + mapped * PAGE_SIZE,
                    permissions,
                )?;
                mapped += 1;
            }
            Ok(())
        })();

        if let Err(error) = result {
            if mapped > 0 {
                self.unmap_vmo_pages(space, va_base, mapped)
                    .expect("rollback user DMA pages mapped by this call");
            }
            for page in 0..pages {
                self.physical
                    .release(phys_base + page * PAGE_SIZE)
                    .expect("rollback user DMA physical frame");
            }
            return Err(error);
        }
        if crate::arch::iommu::map_owner_dma_range(self, owner, phys_base, pages).is_err() {
            self.unmap_vmo_pages(space, va_base, pages)
                .expect("rollback user DMA pages after IOMMU map failure");
            for page in 0..pages {
                self.physical
                    .release(phys_base + page * PAGE_SIZE)
                    .expect("rollback user DMA physical frame");
            }
            return Err(Error::Frames(FrameError::Exhausted));
        }
        Ok(phys_base)
    }

    /// Unmaps Ring-3 DMA pages from `owner`'s isolated VT-d driver domain and inactive
    /// `UserSpace`, then releases all `pages` contiguous physical frames starting at
    /// `phys_base`.
    ///
    /// Caller must ensure Bus Master DMA has already been disabled on any device
    /// programmed with these physical addresses.
    pub(crate) fn free_user_dma_for_owner(
        &mut self,
        owner: u64,
        space: &mut UserSpace,
        va_base: u64,
        phys_base: u64,
        pages: u64,
    ) -> Result<(), Error> {
        if space.inner.is_active() || pages == 0 || !phys_base.is_multiple_of(PAGE_SIZE) {
            return Err(Error::InvalidAddress);
        }
        let byte_len = pages.checked_mul(PAGE_SIZE).ok_or(Error::InvalidAddress)?;
        if phys_base.checked_add(byte_len).is_none() {
            return Err(Error::InvalidAddress);
        }
        crate::arch::iommu::unmap_owner_dma_range(self, owner, phys_base, pages);
        self.unmap_vmo_pages(space, va_base, pages)?;
        for page in 0..pages {
            self.physical
                .release(phys_base + page * PAGE_SIZE)
                .expect("owned user DMA physical frame");
        }
        Ok(())
    }
}
impl DmaRegion {
    pub(crate) fn physical(&self, offset: usize) -> u64 {
        assert!(offset < self.pages * 4096);
        self.physical + offset as u64
    }
    pub(crate) fn read(&self, offset: usize, width: usize) -> u64 {
        assert!(
            [1, 2, 4, 8].contains(&width)
                && offset.is_multiple_of(width)
                && offset + width <= self.pages * 4096
        );
        let pointer = (self.virtual_base + offset as u64) as *const u8;
        // SAFETY: Checked aligned width in owned resident coherent DMA RAM.
        // Device may mutate it; volatile scalar loads create no references.
        unsafe {
            match width {
                1 => pointer.read_volatile() as u64,
                2 => pointer.cast::<u16>().read_volatile() as u64,
                4 => pointer.cast::<u32>().read_volatile() as u64,
                _ => pointer.cast::<u64>().read_volatile(),
            }
        }
    }
    pub(crate) fn write(&mut self, offset: usize, width: usize, value: u64) {
        assert!(
            [1, 2, 4, 8].contains(&width)
                && offset.is_multiple_of(width)
                && offset + width <= self.pages * 4096
        );
        let pointer = (self.virtual_base + offset as u64) as *mut u8;
        // SAFETY: Checked aligned width in owned coherent RAM. The queue owner
        // writes only driver-owned fields or buffers not currently offered to DMA.
        unsafe {
            match width {
                1 => pointer.write_volatile(value as u8),
                2 => pointer.cast::<u16>().write_volatile(value as u16),
                4 => pointer.cast::<u32>().write_volatile(value as u32),
                _ => pointer.cast::<u64>().write_volatile(value),
            }
        }
    }
}
