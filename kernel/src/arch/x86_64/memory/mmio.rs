// SPDX-License-Identifier: Apache-2.0
//! Uncached MMIO and write-combining framebuffer page mapping (always `NX`).
//!
//! Kernel MMIO mappings live in dedicated PML4 slot 480 (`KERNEL_MMIO_BASE`),
//! disjoint from HHDM and the kernel ELF image. Mapped physical device frames
//! are never owned or released by the RAM frame allocator.

use super::{
    Error, Memory, UserSpace,
    tables::{DeviceCaching, PAGE_SIZE_2M, PAGES_PER_2M},
    user,
};
use alloc::vec::Vec;
use rustic_kernel::memory::{FrameError, PAGE_SIZE};

/// Dedicated kernel MMIO virtual window at PML4 slot 480 (512 GiB), non-overlapping
/// with HHDM and the kernel ELF image. The final page is reserved for transient
/// single-page accesses (`with_mmio_page`) that reclaim their page tables immediately.
pub(super) const KERNEL_MMIO_BASE: u64 = 0xffff_f000_0000_0000;
const KERNEL_MMIO_END: u64 = 0xffff_f080_0000_0000;
pub(super) const KERNEL_MMIO_SCRATCH: u64 = KERNEL_MMIO_END - PAGE_SIZE;
const MAX_PHYSICAL_READ_BYTES: usize = 4 * 1024 * 1024;

impl Memory {
    /// Maps `[physical, physical + pages * 4096)` as uncached (`PWT | PCD | NX`),
    /// writable supervisor pages in the dedicated kernel MMIO window and returns
    /// the virtual base address. Atomic on error: any page-table levels allocated
    /// by this call are rolled back without modifying `mmio_next` or `physical`.
    pub(crate) fn map_mmio(&mut self, physical: u64, pages: u64) -> Result<u64, Error> {
        self.map_device(physical, pages, DeviceCaching::Uncached)
    }

    /// Like [`Memory::map_mmio`], but write-combining. Only for framebuffer memory.
    pub(crate) fn map_framebuffer(&mut self, physical: u64, pages: u64) -> Result<u64, Error> {
        self.map_device(physical, pages, DeviceCaching::WriteCombining)
    }

    fn map_device(
        &mut self,
        physical: u64,
        pages: u64,
        caching: DeviceCaching,
    ) -> Result<u64, Error> {
        if pages == 0 || !physical.is_multiple_of(PAGE_SIZE) {
            return Err(Error::InvalidAddress);
        }
        let byte_len = pages.checked_mul(PAGE_SIZE).ok_or(Error::InvalidAddress)?;
        if physical.checked_add(byte_len).is_none() {
            return Err(Error::InvalidAddress);
        }
        let base = self.mmio_next;
        let end = base
            .checked_add(byte_len)
            .filter(|&end| end <= KERNEL_MMIO_SCRATCH)
            .ok_or(Error::InvalidAddress)?;

        let mut mapped = 0u64;
        let result = (|| {
            while mapped < pages {
                let offset = mapped * PAGE_SIZE;
                self.kernel.map_mmio_page(
                    &mut self.physical,
                    base + offset,
                    physical + offset,
                    false,
                    caching,
                )?;
                mapped += 1;
            }
            Ok(())
        })();

        if let Err(error) = result {
            for index in 0..mapped {
                self.kernel
                    .unmap_address_keep_frame(&mut self.physical, base + index * PAGE_SIZE)
                    .expect("rollback kernel MMIO page");
            }
            return Err(error);
        }

        self.mmio_next = end;
        Ok(base)
    }

    /// Reads `len` bytes from arbitrary physical address `physical` by mapping
    /// the spanning pages into the kernel MMIO window. Safe for firmware tables
    /// (such as ACPI RSDP/XSDT/MADT/MCFG) placed outside managed RAM or HHDM.
    pub(crate) fn read_physical_bytes(
        &mut self,
        physical: u64,
        len: usize,
    ) -> Result<Vec<u8>, Error> {
        if len == 0 {
            return Ok(Vec::new());
        }
        if len > MAX_PHYSICAL_READ_BYTES {
            return Err(Error::InvalidAddress);
        }
        let len_u64 = u64::try_from(len).map_err(|_| Error::InvalidAddress)?;
        let end = physical.checked_add(len_u64).ok_or(Error::InvalidAddress)?;
        let page_base = physical & !(PAGE_SIZE - 1);
        let offset = (physical - page_base) as usize;
        let pages = (end - page_base).div_ceil(PAGE_SIZE);

        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(len).is_err() {
            return Err(Error::Frames(FrameError::Exhausted));
        }
        let virtual_base = self.map_mmio(page_base, pages)?;
        let source = (virtual_base + offset as u64) as *const u8;
        for index in 0..len {
            // SAFETY: `map_mmio` mapped `pages` contiguous pages at `virtual_base`
            // covering `[offset, offset + len)` in the active kernel address space.
            // Volatile byte loads avoid creating Rust references to uncached firmware memory.
            let byte = unsafe { source.add(index).read_volatile() };
            bytes.push(byte);
        }
        Ok(bytes)
    }

    /// Temporarily maps one 4 KiB uncached physical MMIO page at the reserved
    /// scratch address, runs `f(va)`, and immediately unmaps the page so any
    /// newly allocated page-table frames are reclaimed with zero net frame delta.
    pub(crate) fn with_mmio_page<R>(
        &mut self,
        physical: u64,
        f: impl FnOnce(u64) -> R,
    ) -> Result<R, Error> {
        if !physical.is_multiple_of(PAGE_SIZE) {
            return Err(Error::InvalidAddress);
        }
        self.kernel.map_mmio_page(
            &mut self.physical,
            KERNEL_MMIO_SCRATCH,
            physical,
            false,
            DeviceCaching::Uncached,
        )?;
        let out = f(KERNEL_MMIO_SCRATCH);
        self.kernel
            .unmap_address_keep_frame(&mut self.physical, KERNEL_MMIO_SCRATCH)
            .expect("unmap scratch kernel MMIO page");
        Ok(out)
    }

    /// Maps `[physical, physical + pages * 4096)` as uncached Ring-3 MMIO pages
    /// into an inactive `UserSpace` at `base`. Atomic on error.
    ///
    /// Caller must unmap these pages with [`Memory::unmap_user_mmio`] before
    /// destroying `space`, because MMIO physical frames are not owned by `Physical`.
    pub(crate) fn map_user_mmio(
        &mut self,
        space: &mut UserSpace,
        base: u64,
        physical: u64,
        pages: u64,
    ) -> Result<(), Error> {
        self.map_user_device(space, base, physical, pages, DeviceCaching::Uncached)
    }

    /// Like [`Memory::map_user_mmio`], but write-combining. Only for framebuffer memory.
    pub(crate) fn map_user_framebuffer(
        &mut self,
        space: &mut UserSpace,
        base: u64,
        physical: u64,
        pages: u64,
    ) -> Result<(), Error> {
        self.map_user_device(space, base, physical, pages, DeviceCaching::WriteCombining)
    }

    fn map_user_device(
        &mut self,
        space: &mut UserSpace,
        base: u64,
        physical: u64,
        pages: u64,
        caching: DeviceCaching,
    ) -> Result<(), Error> {
        if space.inner.is_active() || pages == 0 || !physical.is_multiple_of(PAGE_SIZE) {
            return Err(Error::InvalidAddress);
        }
        let byte_len = pages.checked_mul(PAGE_SIZE).ok_or(Error::InvalidAddress)?;
        if physical.checked_add(byte_len).is_none() {
            return Err(Error::InvalidAddress);
        }

        let allow_huge_2m = caching == DeviceCaching::WriteCombining;
        let mut mapped = 0u64;
        let result = (|| {
            while mapped < pages {
                let page = user::page_of(base, mapped)?;
                let va = page.address();
                let phys = physical + mapped * PAGE_SIZE;
                if allow_huge_2m
                    && pages - mapped >= PAGES_PER_2M
                    && va.is_multiple_of(PAGE_SIZE_2M)
                    && phys.is_multiple_of(PAGE_SIZE_2M)
                {
                    space
                        .inner
                        .map_mmio_page_2m(&mut self.physical, va, phys, true, caching)?;
                    mapped += PAGES_PER_2M;
                } else {
                    space
                        .inner
                        .map_mmio_page(&mut self.physical, va, phys, true, caching)?;
                    mapped += 1;
                }
            }
            Ok(())
        })();

        if result.is_err() && mapped > 0 {
            self.unmap_user_mmio(space, base, mapped)
                .expect("rollback user MMIO pages mapped by this call");
        }
        result
    }

    /// Unmaps Ring-3 MMIO/framebuffer pages (both 4 KiB PT and 2 MiB PD huge leaves) from an
    /// inactive `UserSpace` WITHOUT releasing the underlying physical device addresses.
    pub(crate) fn unmap_user_mmio(
        &mut self,
        space: &mut UserSpace,
        base: u64,
        pages: u64,
    ) -> Result<(), Error> {
        if space.inner.is_active() || pages == 0 {
            return Err(Error::InvalidAddress);
        }
        let mut unmapped = 0u64;
        while unmapped < pages {
            let page = user::page_of(base, unmapped)?;
            let step = space.inner.unmap_mmio_step_keep_frame(
                &mut self.physical,
                page.address(),
                pages - unmapped,
            )?;
            unmapped += step;
        }
        Ok(())
    }
}
