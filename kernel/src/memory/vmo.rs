// SPDX-License-Identifier: Apache-2.0
//! Pure Virtual Memory Object (VMO) capability and reference-count owner.
//!
//! Tracks physical frame lists, owner-bound capability handles (domain `2`),
//! and per-owner virtual mappings inside [`WINDOW_BASE`]..[`WINDOW_END`].
//! Performs no CPU instructions, page-table writes, or pointer dereferences:
//! callers execute frame allocation/release and PTE mapping in the arch layer.

use super::PAGE_SIZE;
use alloc::vec::Vec;
use rustic_abi::vmo::{self as abi, RIGHT_ALL, RIGHT_MAP, RIGHT_READ, RIGHT_TRANSFER, RIGHT_WRITE};

/// First virtual address of the per-process 512 MiB VMO mapping window.
pub const WINDOW_BASE: u64 = 0x2000_0000;
/// Exclusive upper bound of the per-process VMO mapping window.
pub const WINDOW_END: u64 = 0x4000_0000;

/// Maximum live VMO objects tracked across the kernel.
pub const MAX_VMOS: usize = 512;
/// Maximum live VMO capability handles across all owners.
pub const MAX_HANDLES: usize = 512;
/// Maximum live VMO capability handles per owner.
pub const HANDLES_PER_OWNER: usize = 96;
/// Maximum active VMO mappings across all owners.
pub const MAX_MAPPINGS: usize = 512;
/// Maximum active VMO mappings per owner.
pub const MAX_MAPPINGS_PER_OWNER: usize = 96;
/// Maximum total VMO physical pages (8 MiB) owned/created by a single process on <= 1 GiB RAM.
pub const MAX_VMO_PAGES_PER_OWNER: u64 = 2048;
/// Maximum combined physical memory pages (heap + created VMOs = 36 MiB) per process on <= 1 GiB RAM.
pub const MAX_PROC_MEMORY_PAGES: u64 = 9_216;
/// Ceiling on proportionally scaled per-owner VMO pages on > 1 GiB systems (256 MiB on >= 2 GiB).
pub const MAX_SCALED_VMO_PAGES_PER_OWNER: u64 = 65_536;
/// Ceiling on proportionally scaled combined physical pages per process on > 1 GiB systems (320 MiB).
pub const MAX_SCALED_PROC_MEMORY_PAGES: u64 = 81_920;
/// RAM threshold below which legacy small-VM OOM quotas remain active (1 GiB).
const PROPORTIONAL_QUOTA_RAM_THRESHOLD: u64 = 1 << 30;

/// Per-process physical memory quotas scaled to firmware-reported usable RAM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryQuotas {
    /// Maximum live VMO physical pages owned/created by a single process.
    pub max_vmo_pages_per_owner: u64,
    /// Maximum combined physical memory pages (heap + created VMOs) per process.
    pub max_proc_memory_pages: u64,
}

impl MemoryQuotas {
    /// Conservative baseline quotas active on `<= 1 GiB` systems and default unit tests.
    pub const DEFAULT: Self = Self {
        max_vmo_pages_per_owner: MAX_VMO_PAGES_PER_OWNER,
        max_proc_memory_pages: MAX_PROC_MEMORY_PAGES,
    };

    /// Computes per-process VMO and combined physical page limits for a machine with
    /// `usable_bytes` of usable physical RAM.
    ///
    /// Systems with `<= 1 GiB` keep `MAX_VMO_PAGES_PER_OWNER` (8 MiB) and
    /// `MAX_PROC_MEMORY_PAGES` (36 MiB) to preserve small-VM OOM containment tests.
    /// Larger machines scale proportionally (`total_pages / 6` clamped to
    /// `[MAX_PROC_MEMORY_PAGES, 81_920]`, VMO cap `total_pages / 8` clamped to
    /// `[MAX_VMO_PAGES_PER_OWNER, 65_536]` — giving 192 MiB at 1.5 GiB and 256 MiB at >= 2 GiB
    /// so full distro Linux Driver-Domain kernels unpack initramfs and load firmware without OOM).
    pub const fn for_ram_bytes(usable_bytes: u64) -> Self {
        if usable_bytes <= PROPORTIONAL_QUOTA_RAM_THRESHOLD {
            return Self::DEFAULT;
        }
        let total_pages = usable_bytes / PAGE_SIZE;
        let proc_scaled = total_pages / 6;
        let max_proc_memory_pages = if proc_scaled < MAX_PROC_MEMORY_PAGES {
            MAX_PROC_MEMORY_PAGES
        } else if proc_scaled > MAX_SCALED_PROC_MEMORY_PAGES {
            MAX_SCALED_PROC_MEMORY_PAGES
        } else {
            proc_scaled
        };
        let vmo_scaled = total_pages / 8;
        let max_vmo_pages_per_owner = if vmo_scaled < MAX_VMO_PAGES_PER_OWNER {
            MAX_VMO_PAGES_PER_OWNER
        } else if vmo_scaled > MAX_SCALED_VMO_PAGES_PER_OWNER {
            MAX_SCALED_VMO_PAGES_PER_OWNER
        } else {
            vmo_scaled
        };
        Self {
            max_vmo_pages_per_owner,
            max_proc_memory_pages,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmoError {
    Handle,
    Denied,
    Size,
    Address,
    Invalid,
    Full,
    NotMapped,
}

impl From<crate::handles::Error> for VmoError {
    fn from(error: crate::handles::Error) -> Self {
        match error {
            crate::handles::Error::Handle => Self::Handle,
            crate::handles::Error::Denied => Self::Denied,
            crate::handles::Error::Quota => Self::Full,
        }
    }
}

impl From<VmoError> for rustic_abi::runtime::Error {
    fn from(error: VmoError) -> Self {
        match error {
            VmoError::Handle | VmoError::NotMapped => Self::NotFound,
            VmoError::Denied => Self::Denied,
            VmoError::Size => Self::Size,
            VmoError::Address => Self::Address,
            VmoError::Invalid => Self::Invalid,
            VmoError::Full => Self::Full,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct VmoId(u64);

struct VmoObject {
    id: VmoId,
    creator: u64,
    frames: Vec<u64>,
    handle_refs: usize,
    mapping_refs: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MappingRecord {
    owner: u64,
    vmo: VmoId,
    base_va: u64,
    pages: u64,
    writable: bool,
}

pub struct VmoTable {
    vmos: Vec<Option<VmoObject>>,
    handles: crate::handles::Table<VmoId, MAX_HANDLES, HANDLES_PER_OWNER>,
    owner_handles: Vec<(u64, usize)>,
    owner_pages: Vec<(u64, u64)>,
    mappings: Vec<MappingRecord>,
    next_id: u64,
}

impl Default for VmoTable {
    fn default() -> Self {
        Self::new()
    }
}

impl VmoTable {
    pub const fn new() -> Self {
        Self {
            vmos: Vec::new(),
            handles: crate::handles::Table::new(2, RIGHT_ALL, RIGHT_TRANSFER),
            owner_handles: Vec::new(),
            owner_pages: Vec::new(),
            mappings: Vec::new(),
            next_id: 1,
        }
    }

    /// Returns total live VMO physical pages currently charged to `owner`.
    pub fn owner_vmo_pages(&self, owner: u64) -> u64 {
        self.owner_pages
            .iter()
            .find(|(o, _)| *o == owner)
            .map_or(0, |(_, pages)| *pages)
    }

    /// Pre-validates size and per-process VMO + combined physical page quotas against
    /// `quotas` before allocating physical frames.
    pub fn can_create_with_quotas(
        &self,
        owner: u64,
        pages: u64,
        heap_pages: u64,
        quotas: MemoryQuotas,
    ) -> Result<(), VmoError> {
        if !abi::pages_valid(pages) {
            return Err(VmoError::Size);
        }
        let owned_pages = self.owner_vmo_pages(owner);
        let next_vmo_pages = owned_pages.checked_add(pages).ok_or(VmoError::Full)?;
        let next_total_pages = next_vmo_pages
            .checked_add(heap_pages)
            .ok_or(VmoError::Full)?;
        if self.live_vmos() >= MAX_VMOS
            || self.handles.count() >= MAX_HANDLES
            || self.owner_handle_count(owner) >= HANDLES_PER_OWNER
            || next_vmo_pages > quotas.max_vmo_pages_per_owner
            || next_total_pages > quotas.max_proc_memory_pages
            || self.next_id == u64::MAX
        {
            return Err(VmoError::Full);
        }
        Ok(())
    }

    /// Pre-validates size and per-process VMO + combined physical page quotas before
    /// allocating physical frames using [`MemoryQuotas::DEFAULT`].
    pub fn can_create_with_heap(
        &self,
        owner: u64,
        pages: u64,
        heap_pages: u64,
    ) -> Result<(), VmoError> {
        self.can_create_with_quotas(owner, pages, heap_pages, MemoryQuotas::DEFAULT)
    }

    /// Pre-validates size and quota before physical frames are allocated.
    pub fn can_create(&self, owner: u64, pages: u64) -> Result<(), VmoError> {
        self.can_create_with_heap(owner, pages, 0)
    }

    /// Registers a newly allocated physical frame list and returns a full-rights
    /// capability handle for `owner`.
    pub fn create(&mut self, owner: u64, frames: Vec<u64>) -> Result<u64, VmoError> {
        self.create_or_return(owner, frames).map_err(|(err, _)| err)
    }

    /// Like [`Self::create`], but returns ownership of `frames` on failure so the
    /// syscall layer can release them back to the physical allocator without leaks.
    pub fn create_or_return(
        &mut self,
        owner: u64,
        frames: Vec<u64>,
    ) -> Result<u64, (VmoError, Vec<u64>)> {
        self.create_or_return_with_quotas(owner, frames, 0, MemoryQuotas::DEFAULT)
    }

    /// Registers a newly allocated physical frame list enforcing `quotas` against
    /// `owner`'s VMO and combined (`heap_pages + vmo_pages`) budgets, returning
    /// ownership of `frames` on failure so callers never leak physical pages.
    pub fn create_or_return_with_quotas(
        &mut self,
        owner: u64,
        frames: Vec<u64>,
        heap_pages: u64,
        quotas: MemoryQuotas,
    ) -> Result<u64, (VmoError, Vec<u64>)> {
        let pages = frames.len() as u64;
        if let Err(err) = self.can_create_with_quotas(owner, pages, heap_pages, quotas) {
            return Err((err, frames));
        }
        let existing = self.vmos.iter().position(Option::is_none);
        if existing.is_none() && self.vmos.len() >= MAX_VMOS {
            return Err((VmoError::Full, frames));
        }
        let Some(next) = self.next_id.checked_add(1) else {
            return Err((VmoError::Full, frames));
        };
        let id = VmoId(self.next_id);
        let handle = match self.handles.grant(owner, id, RIGHT_ALL) {
            Ok(handle) => handle,
            Err(error) => return Err((error.into(), frames)),
        };
        let object = Some(VmoObject {
            id,
            creator: owner,
            frames,
            handle_refs: 1,
            mapping_refs: 0,
        });
        match existing {
            Some(slot) => self.vmos[slot] = object,
            None => self.vmos.push(object),
        }
        self.next_id = next;
        self.inc_owner_handle(owner);
        self.inc_owner_pages(owner, pages);
        Ok(handle)
    }

    /// Duplicates `handle` for `peer` with attenuated `rights`.
    ///
    /// Requires `RIGHT_TRANSFER` on `handle` and enforces that `rights` is a
    /// non-empty subset of the caller's existing rights.
    pub fn share(
        &mut self,
        owner: u64,
        handle: u64,
        peer: u64,
        rights: u8,
    ) -> Result<u64, VmoError> {
        if rights == 0 || rights & !RIGHT_ALL != 0 {
            return Err(VmoError::Denied);
        }
        let id = self
            .handles
            .resolve(owner, handle, RIGHT_TRANSFER | rights)?;
        let peer_handle = self.handles.grant(peer, id, rights)?;
        let slot = self.vmo_slot(id);
        self.vmos[slot]
            .as_mut()
            .expect("live handle owns VMO")
            .handle_refs += 1;
        self.inc_owner_handle(peer);
        Ok(peer_handle)
    }

    /// Reserves a non-overlapping virtual range inside [`WINDOW_BASE`]..[`WINDOW_END`],
    /// increments the VMO's mapping count, and returns `(base_va, frames)` for the
    /// arch layer to install into `owner`'s address space.
    pub fn prepare_map(
        &mut self,
        owner: u64,
        handle: u64,
        hint: Option<u64>,
        writable: bool,
    ) -> Result<(u64, &[u64]), VmoError> {
        let required = RIGHT_MAP | if writable { RIGHT_WRITE } else { 0 };
        let id = self.handles.resolve(owner, handle, required)?;
        if self.mappings.len() >= MAX_MAPPINGS
            || self.owner_mapping_count(owner) >= MAX_MAPPINGS_PER_OWNER
        {
            return Err(VmoError::Full);
        }
        let slot = self.vmo_slot(id);
        let pages = self.vmos[slot]
            .as_ref()
            .expect("live handle owns VMO")
            .frames
            .len() as u64;
        let base_va = self.allocate_va(owner, hint, pages)?;
        self.mappings.push(MappingRecord {
            owner,
            vmo: id,
            base_va,
            pages,
            writable,
        });
        let vmo = self.vmos[slot].as_mut().expect("live handle owns VMO");
        vmo.mapping_refs += 1;
        Ok((base_va, &vmo.frames))
    }

    /// Reverts a [`Self::prepare_map`] reservation when page-table mapping fails.
    pub fn rollback_map(&mut self, owner: u64, base: u64) {
        if let Some(pos) = self
            .mappings
            .iter()
            .position(|m| m.owner == owner && m.base_va == base)
        {
            let record = self.mappings.swap_remove(pos);
            let slot = self.vmo_slot(record.vmo);
            let vmo = self.vmos[slot].as_mut().expect("mapped VMO exists");
            vmo.mapping_refs -= 1;
        }
    }

    /// Removes the active mapping at `base` owned by `owner`.
    ///
    /// Returns `(base, pages, Some(frames))` when removing this mapping drops both
    /// `handle_refs` and `mapping_refs` to zero; the caller must unmap PTEs first
    /// and then release the returned frames.
    pub fn unmap(
        &mut self,
        owner: u64,
        base: u64,
    ) -> Result<(u64, u64, Option<Vec<u64>>), VmoError> {
        let pos = self
            .mappings
            .iter()
            .position(|m| m.owner == owner && m.base_va == base)
            .ok_or(VmoError::NotMapped)?;
        let record = self.mappings.swap_remove(pos);
        let freed = self.release_mapping_ref(record.vmo);
        Ok((record.base_va, record.pages, freed))
    }

    /// Closes `handle` owned by `owner`. Returns `Some(frames)` only if no handles
    /// and no mappings still reference the underlying VMO.
    pub fn close(&mut self, owner: u64, handle: u64) -> Result<Option<Vec<u64>>, VmoError> {
        let id = self.handles.remove(owner, handle)?;
        self.dec_owner_handle(owner);
        let slot = self.vmo_slot(id);
        let vmo = self.vmos[slot].as_mut().expect("live handle owns VMO");
        vmo.handle_refs -= 1;
        if vmo.handle_refs == 0 && vmo.mapping_refs == 0 {
            let obj = self.vmos[slot].take().expect("owned VMO slot");
            self.dec_owner_pages(obj.creator, obj.frames.len() as u64);
            return Ok(Some(obj.frames));
        }
        Ok(None)
    }

    /// Returns the page count of the VMO named by `handle`.
    pub fn info(&self, owner: u64, handle: u64) -> Result<u64, VmoError> {
        let id = self.handles.resolve(owner, handle, 0)?;
        let slot = self.vmo_slot(id);
        Ok(self.vmos[slot]
            .as_ref()
            .expect("live handle owns VMO")
            .frames
            .len() as u64)
    }

    /// Resolves `handle` owned by `owner` with `RIGHT_READ` and returns the
    /// underlying physical frame addresses for kernel-side inspection.
    pub fn read_frames(&self, owner: u64, handle: u64) -> Result<&[u64], VmoError> {
        let id = self.handles.resolve(owner, handle, RIGHT_READ)?;
        let slot = self.vmo_slot(id);
        Ok(&self.vmos[slot]
            .as_ref()
            .expect("live handle owns VMO")
            .frames)
    }

    /// Returns whether `owner` holds an active mapping at `base` and if it is writable.
    pub fn mapping_writable(&self, owner: u64, base: u64) -> Option<bool> {
        self.mappings
            .iter()
            .find(|m| m.owner == owner && m.base_va == base)
            .map(|m| m.writable)
    }

    /// Releases every VMO handle and mapping owned by `owner`.
    ///
    /// Returns `(ranges_to_unmap, frame_lists_to_free)`. The caller MUST unmap every
    /// `(base_va, pages)` from `owner`'s address space with `unmap_vmo_pages` BEFORE
    /// destroying the address space, and then release each frame list in `frame_lists_to_free`.
    pub fn close_owner(&mut self, owner: u64) -> (Vec<(u64, u64)>, Vec<Vec<u64>>) {
        let mut ranges = Vec::new();
        let mut freed = Vec::new();
        while let Some(handle) = self.handles.first(owner) {
            if let Some(frames) = self.close(owner, handle).expect("owned live VMO handle") {
                freed.push(frames);
            }
        }
        let mut index = 0;
        while index < self.mappings.len() {
            if self.mappings[index].owner == owner {
                let record = self.mappings.swap_remove(index);
                ranges.push((record.base_va, record.pages));
                if let Some(frames) = self.release_mapping_ref(record.vmo) {
                    freed.push(frames);
                }
            } else {
                index += 1;
            }
        }
        (ranges, freed)
    }

    /// Pins a VMO's physical frames for hardware EPT mapping (`M71`), enforcing owner
    /// capability and `RIGHT_READ` (plus `RIGHT_WRITE` when `require_write` is set).
    ///
    /// Increments `mapping_refs` so frames remain allocated even if the caller closes
    /// its VMO handle before destroying the VM. Must be paired with [`Self::unpin_frames_for_ept`].
    pub fn pin_frames_for_ept(
        &mut self,
        owner: u64,
        handle: u64,
        require_write: bool,
    ) -> Result<(u64, Vec<u64>), VmoError> {
        let required = if require_write {
            RIGHT_READ | RIGHT_WRITE
        } else {
            RIGHT_READ
        };
        let id = self.handles.resolve(owner, handle, required)?;
        let slot = self.vmo_slot(id);
        let vmo = self.vmos[slot].as_mut().expect("live VMO handle");
        vmo.mapping_refs = vmo.mapping_refs.checked_add(1).ok_or(VmoError::Full)?;
        Ok((id.0, vmo.frames.clone()))
    }

    /// Releases one EPT pin previously acquired by [`Self::pin_frames_for_ept`],
    /// returning the VMO's physical frames for release when no handles or mappings remain.
    pub fn unpin_frames_for_ept(&mut self, vmo_id_raw: u64) -> Option<Vec<u64>> {
        self.release_mapping_ref(VmoId(vmo_id_raw))
    }

    /// Live `(vmos, handles, mappings)` counts for leak assertions.
    pub fn live_counts(&self) -> (usize, usize, usize) {
        (self.live_vmos(), self.handles.count(), self.mappings.len())
    }

    fn live_vmos(&self) -> usize {
        self.vmos.iter().flatten().count()
    }

    fn vmo_slot(&self, id: VmoId) -> usize {
        self.vmos
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|obj| obj.id == id))
            .expect("live reference owns VMO")
    }

    fn release_mapping_ref(&mut self, id: VmoId) -> Option<Vec<u64>> {
        let slot = self.vmo_slot(id);
        let vmo = self.vmos[slot].as_mut().expect("mapped VMO exists");
        vmo.mapping_refs -= 1;
        if vmo.handle_refs == 0 && vmo.mapping_refs == 0 {
            let obj = self.vmos[slot].take().expect("mapped VMO slot");
            self.dec_owner_pages(obj.creator, obj.frames.len() as u64);
            return Some(obj.frames);
        }
        None
    }

    fn inc_owner_pages(&mut self, owner: u64, pages: u64) {
        if let Some((_, count)) = self.owner_pages.iter_mut().find(|(o, _)| *o == owner) {
            *count += pages;
        } else {
            self.owner_pages.push((owner, pages));
        }
    }

    fn dec_owner_pages(&mut self, owner: u64, pages: u64) {
        if let Some(pos) = self.owner_pages.iter().position(|(o, _)| *o == owner) {
            self.owner_pages[pos].1 = self.owner_pages[pos].1.saturating_sub(pages);
            if self.owner_pages[pos].1 == 0 {
                self.owner_pages.swap_remove(pos);
            }
        }
    }

    fn owner_handle_count(&self, owner: u64) -> usize {
        self.owner_handles
            .iter()
            .find(|(o, _)| *o == owner)
            .map_or(0, |(_, count)| *count)
    }

    fn inc_owner_handle(&mut self, owner: u64) {
        if let Some((_, count)) = self.owner_handles.iter_mut().find(|(o, _)| *o == owner) {
            *count += 1;
        } else {
            self.owner_handles.push((owner, 1));
        }
    }

    fn dec_owner_handle(&mut self, owner: u64) {
        if let Some(pos) = self.owner_handles.iter().position(|(o, _)| *o == owner) {
            self.owner_handles[pos].1 -= 1;
            if self.owner_handles[pos].1 == 0 {
                self.owner_handles.swap_remove(pos);
            }
        }
    }

    fn owner_mapping_count(&self, owner: u64) -> usize {
        self.mappings.iter().filter(|m| m.owner == owner).count()
    }

    fn allocate_va(&self, owner: u64, hint: Option<u64>, pages: u64) -> Result<u64, VmoError> {
        let byte_len = pages.checked_mul(PAGE_SIZE).ok_or(VmoError::Size)?;
        if let Some(addr) = hint {
            if !addr.is_multiple_of(PAGE_SIZE) || addr < WINDOW_BASE {
                return Err(VmoError::Address);
            }
            let end = addr.checked_add(byte_len).ok_or(VmoError::Address)?;
            if end > WINDOW_END || self.overlaps(owner, addr, end).is_some() {
                return Err(VmoError::Address);
            }
            return Ok(addr);
        }
        let mut candidate = WINDOW_BASE;
        loop {
            let end = candidate.checked_add(byte_len).ok_or(VmoError::Address)?;
            if end > WINDOW_END {
                return Err(VmoError::Address);
            }
            match self.overlaps(owner, candidate, end) {
                Some(conflict_end) => candidate = conflict_end,
                None => return Ok(candidate),
            }
        }
    }

    fn overlaps(&self, owner: u64, start: u64, end: u64) -> Option<u64> {
        let mut highest_end: Option<u64> = None;
        for m in &self.mappings {
            if m.owner != owner {
                continue;
            }
            let m_end = m.base_va + m.pages * PAGE_SIZE;
            if start < m_end && end > m.base_va {
                highest_end = Some(highest_end.map_or(m_end, |cur| cur.max(m_end)));
            }
        }
        highest_end
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn read_frames_checks_owner_and_read_right() {
        let mut table = VmoTable::new();
        let frames = vec![0x20_0000, 0x20_1000];
        let owner_handle = table.create(1, frames.clone()).unwrap();
        assert_eq!(table.read_frames(1, owner_handle), Ok(frames.as_slice()));
        assert_eq!(table.read_frames(2, owner_handle), Err(VmoError::Handle));

        let read_handle = table.share(1, owner_handle, 2, RIGHT_READ).unwrap();
        assert_eq!(table.read_frames(2, read_handle), Ok(frames.as_slice()));

        let map_only_handle = table.share(1, owner_handle, 3, RIGHT_MAP).unwrap();
        assert_eq!(table.read_frames(3, map_only_handle), Err(VmoError::Denied));

        assert_eq!(table.close(1, owner_handle), Ok(None));
        assert_eq!(table.read_frames(1, owner_handle), Err(VmoError::Handle));
        assert_eq!(table.close(2, read_handle), Ok(None));
        assert_eq!(table.close(3, map_only_handle), Ok(Some(frames)));
        assert_eq!(table.live_counts(), (0, 0, 0));
        assert_eq!(table.owner_vmo_pages(1), 0);
    }

    #[test]
    fn enforces_per_owner_vmo_and_combined_heap_page_quotas() {
        let mut table = VmoTable::new();
        // Owner 1 allocates two 1024-page VMOs (reaching MAX_VMO_PAGES_PER_OWNER = 2048).
        let h1 = table.create(1, vec![0x1000; 1024]).unwrap();
        let h2 = table.create(1, vec![0x2000; 1024]).unwrap();
        assert_eq!(table.owner_vmo_pages(1), 2048);

        // One more page for owner 1 is cleanly rejected with VmoError::Full.
        assert_eq!(table.can_create(1, 1), Err(VmoError::Full));
        assert!(matches!(
            table.create_or_return(1, vec![0x3000]),
            Err((VmoError::Full, returned)) if returned.len() == 1
        ));

        // Sibling owner 2 is completely unaffected by owner 1's OOM containment.
        let sibling = table.create(2, vec![0x4000; 512]).unwrap();
        assert_eq!(table.owner_vmo_pages(2), 512);

        // Combined heap + VMO quota prevents exhausting both pools simultaneously.
        assert_eq!(
            table.can_create_with_heap(2, 1024, MAX_PROC_MEMORY_PAGES - 1000),
            Err(VmoError::Full)
        );

        // Closing owner 1's VMOs reclaims its quota cleanly.
        assert!(table.close(1, h1).unwrap().is_some());
        assert!(table.close(1, h2).unwrap().is_some());
        assert_eq!(table.owner_vmo_pages(1), 0);
        let h3 = table.create(1, vec![0x5000; 4]).unwrap();
        assert!(table.close(1, h3).unwrap().is_some());
        assert!(table.close(2, sibling).unwrap().is_some());
        assert_eq!(table.live_counts(), (0, 0, 0));
        assert_eq!(table.owner_vmo_pages(1), 0);
        assert_eq!(table.owner_vmo_pages(2), 0);
    }

    #[test]
    fn ept_pin_keeps_vmo_frames_alive_across_handle_close_until_unpin() {
        let mut table = VmoTable::new();
        let frames = vec![0x40_0000, 0x40_1000];
        let h = table.create(7, frames.clone()).unwrap();
        let ro = table.share(7, h, 8, RIGHT_READ).unwrap();

        // Read-only handle cannot pin writable EPT pages, but can pin read-only.
        assert_eq!(table.pin_frames_for_ept(8, ro, true), Err(VmoError::Denied));
        let (vmo_id, pinned) = table.pin_frames_for_ept(7, h, true).unwrap();
        assert_eq!(pinned, frames);

        // Closing all handles keeps frames pinned until EPT releases its pin.
        assert_eq!(table.close(7, h), Ok(None));
        assert_eq!(table.close(8, ro), Ok(None));
        assert_eq!(table.owner_vmo_pages(7), 2);

        // Unpinning releases the backing frames and clears quota cleanly.
        assert_eq!(table.unpin_frames_for_ept(vmo_id), Some(frames));
        assert_eq!(table.live_counts(), (0, 0, 0));
        assert_eq!(table.owner_vmo_pages(7), 0);
    }

    #[test]
    fn memory_quotas_preserve_small_ram_defaults_and_scale_proportionally() {
        // <= 1 GiB preserves legacy CI/sdk-probe OOM containment caps.
        let q_512m = MemoryQuotas::for_ram_bytes(512 << 20);
        assert_eq!(q_512m.max_vmo_pages_per_owner, MAX_VMO_PAGES_PER_OWNER);
        assert_eq!(q_512m.max_proc_memory_pages, MAX_PROC_MEMORY_PAGES);

        let q_1g = MemoryQuotas::for_ram_bytes(1 << 30);
        assert_eq!(q_1g, MemoryQuotas::DEFAULT);

        // Strictly between 1 GiB and 2 GiB scales proportionally below ceilings.
        let q_1536m = MemoryQuotas::for_ram_bytes(1536 << 20);
        assert_eq!(q_1536m.max_proc_memory_pages, 65_536);
        assert_eq!(q_1536m.max_vmo_pages_per_owner, 49_152);

        // 2 GiB, 4 GiB, 8 GiB, 16 GiB, and 64 GiB scale cleanly up to the 320 MiB proc / 256 MiB VMO ceilings.
        for gib in [2u64, 4, 8, 16, 64] {
            let q = MemoryQuotas::for_ram_bytes(gib << 30);
            assert_eq!(q.max_proc_memory_pages, 81_920);
            assert_eq!(q.max_vmo_pages_per_owner, 65_536);
        }

        // Scaled quotas allow creating up to 65_536 VMO pages (256 MiB) per owner on >= 4 GiB RAM,
        // while still enforcing the 256 MiB ceiling cleanly.
        let q_4g = MemoryQuotas::for_ram_bytes(4 << 30);
        let mut table = VmoTable::new();
        let mut handles = Vec::new();
        for i in 0..64u64 {
            let h = table
                .create_or_return_with_quotas(1, vec![0x1000 * (i + 1); 1024], 0, q_4g)
                .unwrap();
            handles.push(h);
        }
        assert_eq!(table.owner_vmo_pages(1), 65_536);
        assert_eq!(
            table.can_create_with_quotas(1, 1, 0, q_4g),
            Err(VmoError::Full)
        );
        for h in handles {
            assert!(table.close(1, h).unwrap().is_some());
        }
        assert_eq!(table.live_counts(), (0, 0, 0));
    }
}
