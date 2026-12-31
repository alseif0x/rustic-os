// SPDX-License-Identifier: Apache-2.0
//! Refcounted read-only ELF `.text`/`.rodata` physical-frame cache with real `#PF`
//! demand paging for `ET_DYN` PIE binaries (Servo Readiness Gate G2).
use crate::arch::memory::{Error as MemoryError, Memory, UserSpace};
use alloc::{vec, vec::Vec};
use rustic_kernel::{memory::PAGE_SIZE, process::elf::Image};
use sha2::{Digest, Sha256};

struct CachedRoSegment {
    base_va: u64,
    seg_vaddr: u64,
    file_size: usize,
    executable: bool,
    /// Backing file bytes retained for demand-paged `ET_DYN` segments (empty when eager).
    raw_bytes: Vec<u8>,
    /// Physical frame per page; `None` until faulted in on demand for `ET_DYN` PIEs.
    frames: Vec<Option<u64>>,
}

struct CachedImage {
    digest: [u8; 32],
    refcount: usize,
    demand_paged: bool,
    segments: Vec<CachedRoSegment>,
}

/// Refcounted physical-frame cache for immutable read-only ELF `PT_LOAD` segments.
pub(super) struct SharedTextCache {
    entries: Vec<CachedImage>,
}

/// Result of acquiring shared read-only segment mappings for one process.
pub(super) struct AcquiredText {
    pub(super) digest: [u8; 32],
    /// `(base_va, page_count)` ranges eagerly mapped into `space` (empty when demand-paged).
    pub(super) ranges: Vec<(u64, u64)>,
    /// Number of read-only frames eagerly reused from an existing live process.
    pub(super) reused_frames: usize,
}

impl SharedTextCache {
    pub(super) const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Acquires shared read-only (`!writable`) `PT_LOAD` backing for `image`.
    ///
    /// - `ET_DYN` PIE images register lazy demand-paged backing without allocating or
    ///   mapping `.text`/`.rodata` frames upfront; pages fault in via [`Self::resolve_demand_page`].
    /// - `ET_EXEC` images map read-only frames eagerly while still deduplicating across
    ///   identical binaries.
    pub(super) fn acquire(
        &mut self,
        memory: &mut Memory,
        space: &mut UserSpace,
        bytes: &[u8],
        image: &Image<'_>,
    ) -> Result<Option<AcquiredText>, MemoryError> {
        let has_ro = image.segments().iter().any(|s| !s.writable);
        if !has_ro {
            return Ok(None);
        }
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        let demand_paged = image.is_pie();

        if let Some(entry_idx) = self
            .entries
            .iter()
            .position(|e| e.digest == digest && e.demand_paged == demand_paged)
        {
            if demand_paged {
                self.entries[entry_idx].refcount += 1;
                return Ok(Some(AcquiredText {
                    digest,
                    ranges: Vec::new(),
                    reused_frames: 0,
                }));
            }
            let mut ranges = Vec::with_capacity(self.entries[entry_idx].segments.len());
            let mut reused = 0usize;
            for seg in &self.entries[entry_idx].segments {
                let raw_frames: Vec<u64> = seg.frames.iter().filter_map(|&f| f).collect();
                if let Err(err) =
                    memory.map_shared_ro_pages(space, seg.base_va, &raw_frames, seg.executable)
                {
                    for (base, pages) in ranges {
                        memory
                            .unmap_vmo_pages(space, base, pages)
                            .expect("rollback shared text mapping");
                    }
                    return Err(err);
                }
                reused += raw_frames.len();
                rustic_kernel::memory::insert_coalesced_page_range(
                    &mut ranges,
                    seg.base_va,
                    raw_frames.len() as u64,
                );
            }
            self.entries[entry_idx].refcount += 1;
            return Ok(Some(AcquiredText {
                digest,
                ranges,
                reused_frames: reused,
            }));
        }

        if demand_paged {
            let bias = image.load_bias();
            let mut built = Vec::new();
            for segment in image.segments() {
                if segment.writable {
                    continue;
                }
                let page_count = ((segment.end_page() - segment.start_page()) / PAGE_SIZE) as usize;
                // Store PIE-relative offsets so two instances at distinct ASLR virtual bases
                // share the exact same physical `.text`/`.rodata` frames on demand `#PF`.
                built.push(CachedRoSegment {
                    base_va: segment.start_page() - bias,
                    seg_vaddr: segment.address - bias,
                    file_size: segment.file_size,
                    executable: segment.executable,
                    raw_bytes: image.data(segment).to_vec(),
                    frames: vec![None; page_count],
                });
            }
            self.entries.push(CachedImage {
                digest,
                refcount: 1,
                demand_paged: true,
                segments: built,
            });
            return Ok(Some(AcquiredText {
                digest,
                ranges: Vec::new(),
                reused_frames: 0,
            }));
        }

        // Eager cache miss (`ET_EXEC`): allocate and map RO physical frames immediately.
        let mut built: Vec<CachedRoSegment> = Vec::new();
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        let alloc_result = (|| -> Result<(), MemoryError> {
            for segment in image.segments() {
                if segment.writable {
                    continue;
                }
                let mut raw_frames = Vec::new();
                for page in (segment.start_page()..segment.end_page()).step_by(PAGE_SIZE as usize) {
                    let (offset, data) = page_slice(
                        page,
                        segment.address,
                        segment.file_size,
                        image.data(segment),
                    );
                    match memory.alloc_and_init_ro_frame(offset, data) {
                        Ok(frame) => raw_frames.push(frame),
                        Err(err) => {
                            memory.release_vmo_frames(&raw_frames);
                            return Err(err);
                        }
                    }
                }
                if let Err(err) = memory.map_shared_ro_pages(
                    space,
                    segment.start_page(),
                    &raw_frames,
                    segment.executable,
                ) {
                    memory.release_vmo_frames(&raw_frames);
                    return Err(err);
                }
                rustic_kernel::memory::insert_coalesced_page_range(
                    &mut ranges,
                    segment.start_page(),
                    raw_frames.len() as u64,
                );
                built.push(CachedRoSegment {
                    base_va: segment.start_page(),
                    seg_vaddr: segment.address,
                    file_size: segment.file_size,
                    executable: segment.executable,
                    raw_bytes: Vec::new(),
                    frames: raw_frames.into_iter().map(Some).collect(),
                });
            }
            Ok(())
        })();

        if let Err(err) = alloc_result {
            for (base, pages) in ranges {
                memory
                    .unmap_vmo_pages(space, base, pages)
                    .expect("rollback shared text mapping on miss");
            }
            for seg in &built {
                let raw: Vec<u64> = seg.frames.iter().filter_map(|&f| f).collect();
                memory.release_vmo_frames(&raw);
            }
            return Err(err);
        }

        self.entries.push(CachedImage {
            digest,
            refcount: 1,
            demand_paged: false,
            segments: built,
        });
        Ok(Some(AcquiredText {
            digest,
            ranges,
            reused_frames: 0,
        }))
    }

    /// Resolves one Ring-3 read/exec not-present `#PF` at page-aligned `page_va` for
    /// a demand-paged `ET_DYN` image, allocating & caching the physical frame on first
    /// access or reusing the cached physical frame across sibling processes.
    ///
    /// Returns `None` if `page_va` does not lie in a demand-paged RO segment or if
    /// `is_fetch` violates `NX` (`!seg.executable`).
    /// Returns `Some(Ok((frame, executable, reused)))` when ready to map read-only.
    pub(super) fn resolve_demand_page(
        &mut self,
        digest: [u8; 32],
        load_bias: u64,
        page_va: u64,
        is_fetch: bool,
        memory: &mut Memory,
    ) -> Option<Result<(u64, bool, bool), MemoryError>> {
        let rel_page = page_va.checked_sub(load_bias)?;
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.digest == digest && e.demand_paged)?;
        let seg = entry.segments.iter_mut().find(|s| {
            let end_va = s.base_va + (s.frames.len() as u64) * PAGE_SIZE;
            rel_page >= s.base_va && rel_page < end_va
        })?;
        if is_fetch && !seg.executable {
            return None;
        }
        let page_idx = ((rel_page - seg.base_va) / PAGE_SIZE) as usize;
        if let Some(frame) = seg.frames[page_idx] {
            return Some(Ok((frame, seg.executable, true)));
        }
        let (offset, data) = page_slice(rel_page, seg.seg_vaddr, seg.file_size, &seg.raw_bytes);
        match memory.alloc_and_init_ro_frame(offset, data) {
            Ok(frame) => {
                seg.frames[page_idx] = Some(frame);
                Some(Ok((frame, seg.executable, false)))
            }
            Err(err) => Some(Err(err)),
        }
    }

    /// Decrement the reference count for `digest`, releasing all materialized physical
    /// frames back to `memory` once the last process unmaps them.
    pub(super) fn release(&mut self, digest: [u8; 32], memory: &mut Memory) {
        let Some(idx) = self.entries.iter().position(|e| e.digest == digest) else {
            return;
        };
        self.entries[idx].refcount -= 1;
        if self.entries[idx].refcount == 0 {
            let removed = self.entries.swap_remove(idx);
            for seg in &removed.segments {
                let raw: Vec<u64> = seg.frames.iter().filter_map(|&f| f).collect();
                memory.release_vmo_frames(&raw);
            }
        }
    }

    /// Returns `(live_cached_images, materialized_cached_frames)` for zero-leak assertions.
    pub(super) fn live_counts(&self) -> (usize, usize) {
        let frames = self
            .entries
            .iter()
            .flat_map(|e| e.segments.iter())
            .flat_map(|s| s.frames.iter())
            .filter(|f| f.is_some())
            .count();
        (self.entries.len(), frames)
    }
}

fn page_slice(page: u64, seg_addr: u64, file_size: usize, seg_data: &[u8]) -> (usize, &[u8]) {
    let start = page.max(seg_addr);
    let end = (page + PAGE_SIZE).min(seg_addr + file_size as u64);
    if start < end {
        (
            (start - page) as usize,
            &seg_data[(start - seg_addr) as usize..(end - seg_addr) as usize],
        )
    } else {
        (0, &[])
    }
}
