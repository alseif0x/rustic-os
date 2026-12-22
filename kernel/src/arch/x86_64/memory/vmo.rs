// SPDX-License-Identifier: Apache-2.0
//! Shared-frame VMO allocation and address-space mapping mechanics.
//!
//! Unlike ordinary user pages, VMO physical frames may be mapped into multiple
//! process address spaces simultaneously. [`Memory::unmap_vmo_pages`] therefore
//! removes PTEs and empty page-table levels without releasing the underlying
//! data frames; frames are returned to `Physical` only via
//! [`Memory::release_vmo_frames`] once the pure `VmoTable` drops all references.

use super::{Error, Memory, UserSpace, user};
use alloc::vec::Vec;
use rustic_abi::vmo as abi;
use rustic_kernel::memory::{FrameError, PagePermissions};

impl Memory {
    /// Allocates `pages` zeroed physical frames atomically for a new VMO.
    /// On OOM or invalid count, every frame acquired by this call is released.
    pub(crate) fn alloc_vmo_frames(&mut self, pages: u64) -> Result<Vec<u64>, Error> {
        if !abi::pages_valid(pages) {
            return Err(Error::Frames(FrameError::InvalidRange));
        }
        let count = pages as usize;
        let mut frames = Vec::new();
        if frames.try_reserve_exact(count).is_err() {
            return Err(Error::Frames(FrameError::Exhausted));
        }
        for _ in 0..count {
            match self.physical.allocate_zeroed() {
                Ok(frame) => frames.push(frame),
                Err(error) => {
                    self.release_vmo_frames(&frames);
                    return Err(error);
                }
            }
        }
        Ok(frames)
    }

    /// Releases VMO physical frames back to the physical frame allocator.
    /// Caller guarantees no PTE in any address space still references these frames.
    pub(crate) fn release_vmo_frames(&mut self, frames: &[u64]) {
        for &frame in frames {
            self.physical
                .release(frame)
                .expect("owned VMO physical frame");
        }
    }

    /// Maps `frames` into an inactive `UserSpace` starting at `base` with
    /// `user = true`, `executable = false`. Atomic on error: any PTEs installed
    /// by this call are unmapped without freeing the shared frames.
    pub(crate) fn map_vmo_pages(
        &mut self,
        space: &mut UserSpace,
        base: u64,
        frames: &[u64],
        writable: bool,
    ) -> Result<(), Error> {
        if space.inner.is_active() || frames.is_empty() {
            return Err(Error::InvalidAddress);
        }
        let permissions = PagePermissions {
            writable,
            executable: false,
            user: true,
        };
        let mut mapped = 0usize;
        let result = (|| {
            while mapped < frames.len() {
                let page = user::page_of(base, mapped as u64)?;
                space.inner.map_existing_frame(
                    &mut self.physical,
                    page,
                    frames[mapped],
                    permissions,
                )?;
                mapped += 1;
            }
            Ok(())
        })();
        if result.is_err() && mapped > 0 {
            self.unmap_vmo_pages(space, base, mapped as u64)
                .expect("rollback VMO pages mapped by this call");
        }
        result
    }

    /// Allocates one zeroed physical frame and initializes `[offset..offset+data.len()]`
    /// for a shared read-only ELF `.text`/`.rodata` segment page.
    pub(crate) fn alloc_and_init_ro_frame(
        &mut self,
        offset: usize,
        data: &[u8],
    ) -> Result<u64, Error> {
        if offset
            .checked_add(data.len())
            .is_none_or(|end| end > rustic_kernel::memory::PAGE_SIZE as usize)
        {
            return Err(Error::InvalidAddress);
        }
        let frame = self.physical.allocate_zeroed()?;
        if !data.is_empty() {
            self.physical.initialize_bytes(frame, offset, data);
        }
        Ok(frame)
    }

    /// Maps `frames` read-only (`writable = false, user = true`) into an inactive
    /// `UserSpace` starting at `base` with `executable` set per ELF `PT_LOAD` W^X policy.
    /// Atomic on error: installed PTEs are unmapped without releasing `frames`.
    pub(crate) fn map_shared_ro_pages(
        &mut self,
        space: &mut UserSpace,
        base: u64,
        frames: &[u64],
        executable: bool,
    ) -> Result<(), Error> {
        if space.inner.is_active() || frames.is_empty() {
            return Err(Error::InvalidAddress);
        }
        let permissions = PagePermissions {
            writable: false,
            executable,
            user: true,
        };
        let mut mapped = 0usize;
        let result = (|| {
            while mapped < frames.len() {
                let page = user::page_of(base, mapped as u64)?;
                space.inner.map_existing_frame(
                    &mut self.physical,
                    page,
                    frames[mapped],
                    permissions,
                )?;
                mapped += 1;
            }
            Ok(())
        })();
        if result.is_err() && mapped > 0 {
            self.unmap_vmo_pages(space, base, mapped as u64)
                .expect("rollback shared RO pages mapped by this call");
        }
        result
    }

    /// Unmaps `pages` VMO PTEs from an inactive `UserSpace` starting at `base`
    /// WITHOUT releasing the shared physical data frames.
    pub(crate) fn unmap_vmo_pages(
        &mut self,
        space: &mut UserSpace,
        base: u64,
        pages: u64,
    ) -> Result<(), Error> {
        if space.inner.is_active() {
            return Err(Error::InvalidAddress);
        }
        for index in 0..pages {
            let page = user::page_of(base, index)?;
            space.inner.unmap_keep_frame(&mut self.physical, page)?;
        }
        Ok(())
    }
}
