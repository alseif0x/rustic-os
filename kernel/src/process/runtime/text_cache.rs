// SPDX-License-Identifier: Apache-2.0
//! Refcounted read-only ELF `.text`/`.rodata` physical-frame cache shared across
//! concurrent processes executing identical binaries (Gate G2 foundation).
use crate::arch::memory::{Error as MemoryError, Memory, UserSpace};
use alloc::vec::Vec;
use rustic_kernel::{memory::PAGE_SIZE, process::elf::Image};
use sha2::{Digest, Sha256};

struct CachedRoSegment {
    base_va: u64,
    executable: bool,
    frames: Vec<u64>,
}

struct CachedImage {
    digest: [u8; 32],
    refcount: usize,
    segments: Vec<CachedRoSegment>,
}

/// Refcounted physical-frame cache for immutable read-only ELF `PT_LOAD` segments.
pub(super) struct SharedTextCache {
    entries: Vec<CachedImage>,
}

/// Result of acquiring shared read-only segment mappings for one process.
pub(super) struct AcquiredText {
    pub(super) digest: [u8; 32],
    /// `(base_va, page_count)` ranges mapped via `map_shared_ro_pages` into `space`.
    pub(super) ranges: Vec<(u64, u64)>,
    /// Number of read-only frames reused from an existing live process (`0` on cache miss).
    pub(super) reused_frames: usize,
}

impl SharedTextCache {
    pub(super) const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Map all read-only (`!writable`) `PT_LOAD` segments of `image` into `space`,
    /// reusing cached physical frames when another live process holds the same SHA-256
    /// binary, or allocating and caching them on first load.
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

        if let Some(entry_idx) = self.entries.iter().position(|e| e.digest == digest) {
            let mut ranges = Vec::with_capacity(self.entries[entry_idx].segments.len());
            let mut reused = 0usize;
            for seg in &self.entries[entry_idx].segments {
                if let Err(err) =
                    memory.map_shared_ro_pages(space, seg.base_va, &seg.frames, seg.executable)
                {
                    for (base, pages) in ranges {
                        memory
                            .unmap_vmo_pages(space, base, pages)
                            .expect("rollback shared text mapping");
                    }
                    return Err(err);
                }
                reused += seg.frames.len();
                ranges.push((seg.base_va, seg.frames.len() as u64));
            }
            self.entries[entry_idx].refcount += 1;
            return Ok(Some(AcquiredText {
                digest,
                ranges,
                reused_frames: reused,
            }));
        }

        // Cache miss: allocate read-only physical frames for every !writable segment.
        let mut built: Vec<CachedRoSegment> = Vec::new();
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        let alloc_result = (|| -> Result<(), MemoryError> {
            for segment in image.segments() {
                if segment.writable {
                    continue;
                }
                let mut frames = Vec::new();
                for page in (segment.start_page()..segment.end_page()).step_by(PAGE_SIZE as usize) {
                    let start = page.max(segment.address);
                    let end = (page + PAGE_SIZE).min(segment.address + segment.file_size as u64);
                    let (offset, data) = if start < end {
                        (
                            (start - page) as usize,
                            &image.data(segment)[(start - segment.address) as usize
                                ..(end - segment.address) as usize],
                        )
                    } else {
                        (0, &[][..])
                    };
                    match memory.alloc_and_init_ro_frame(offset, data) {
                        Ok(frame) => frames.push(frame),
                        Err(err) => {
                            memory.release_vmo_frames(&frames);
                            return Err(err);
                        }
                    }
                }
                if let Err(err) = memory.map_shared_ro_pages(
                    space,
                    segment.start_page(),
                    &frames,
                    segment.executable,
                ) {
                    memory.release_vmo_frames(&frames);
                    return Err(err);
                }
                ranges.push((segment.start_page(), frames.len() as u64));
                built.push(CachedRoSegment {
                    base_va: segment.start_page(),
                    executable: segment.executable,
                    frames,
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
                memory.release_vmo_frames(&seg.frames);
            }
            return Err(err);
        }

        self.entries.push(CachedImage {
            digest,
            refcount: 1,
            segments: built,
        });
        Ok(Some(AcquiredText {
            digest,
            ranges,
            reused_frames: 0,
        }))
    }

    /// Decrement the reference count for `digest`, releasing its physical frames
    /// back to `memory` once the last process unmaps them.
    pub(super) fn release(&mut self, digest: [u8; 32], memory: &mut Memory) {
        let Some(idx) = self.entries.iter().position(|e| e.digest == digest) else {
            return;
        };
        self.entries[idx].refcount -= 1;
        if self.entries[idx].refcount == 0 {
            let removed = self.entries.swap_remove(idx);
            for seg in &removed.segments {
                memory.release_vmo_frames(&seg.frames);
            }
        }
    }

    /// Returns `(live_cached_images, total_cached_frames)` for zero-leak assertions.
    pub(super) fn live_counts(&self) -> (usize, usize) {
        let frames = self
            .entries
            .iter()
            .flat_map(|e| e.segments.iter())
            .map(|s| s.frames.len())
            .sum();
        (self.entries.len(), frames)
    }
}
