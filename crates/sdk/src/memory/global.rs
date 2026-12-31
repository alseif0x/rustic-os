// SPDX-License-Identifier: Apache-2.0
//! Guest `#[global_allocator]` backed by [`super::Heap`] under an atomic spinlock.
//!
//! Allocations grow lazily on demand through the kernel memory syscalls and
//! release trailing free pages back to the kernel as blocks are freed, so
//! dropping every `alloc` object returns mapped page count to zero.
use super::allocator::Allocator;
use super::raw::{self, Query};
use super::{Error, Heap, PAGE};
use core::{
    alloc::{GlobalAlloc, Layout},
    cell::UnsafeCell,
    ptr::NonNull,
    sync::atomic::{AtomicBool, Ordering},
};
use rustic_abi::runtime;

/// Disjoint heap runs managed by the global allocator so an explicit `Heap`
/// reserved adjacent to the primary run never blocks future `alloc` growth.
const MAX_HEAPS: usize = 8;

struct GlobalHeap {
    locked: AtomicBool,
    heaps: UnsafeCell<[Option<Heap>; MAX_HEAPS]>,
}

// SAFETY: Every access to `heaps` acquires `locked` with acquire/release
// ordering, serializing all `GlobalAlloc` operations on this guest process.
unsafe impl Sync for GlobalHeap {}

struct Guard<'a>(&'a GlobalHeap);

impl Guard<'_> {
    fn heaps(&mut self) -> &mut [Option<Heap>; MAX_HEAPS] {
        // SAFETY: This guard exclusively holds `self.0.locked`.
        unsafe { &mut *self.0.heaps.get() }
    }
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.0.locked.store(false, Ordering::Release);
    }
}

impl GlobalHeap {
    const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
            heaps: UnsafeCell::new([const { None }; MAX_HEAPS]),
        }
    }

    fn lock(&self) -> Guard<'_> {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        Guard(self)
    }
}

// SAFETY: `GlobalHeap` serializes every `alloc` and `dealloc` through its
// atomic spinlock. Returned non-null pointers originate from `Heap::allocate`
// over kernel-mapped writable pages, satisfy `layout`, and remain valid until
// returned to `dealloc`.
unsafe impl GlobalAlloc for GlobalHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 || layout.align() > Allocator::MAX_ALIGN {
            return core::ptr::null_mut();
        }
        let mut guard = self.lock();
        alloc_locked(guard.heaps(), layout).map_or(core::ptr::null_mut(), NonNull::as_ptr)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let Some(ptr) = NonNull::new(ptr) else {
            return;
        };
        let mut guard = self.lock();
        dealloc_locked(guard.heaps(), ptr, layout);
    }
}

#[global_allocator]
static GLOBAL: GlobalHeap = GlobalHeap::new();

fn alloc_locked(heaps: &mut [Option<Heap>; MAX_HEAPS], layout: Layout) -> Option<NonNull<u8>> {
    for heap in heaps.iter_mut().flatten() {
        if let Ok(ptr) = heap.allocate(layout) {
            return Some(ptr);
        }
    }
    let pages = required_pages(layout)?;
    for heap in heaps.iter_mut().flatten() {
        if let Some(ptr) = grow_and_allocate(heap, layout, pages) {
            return Some(ptr);
        }
    }
    let slot = heaps.iter_mut().find(|slot| slot.is_none())?;
    let (heap, ptr) = reserve_and_allocate(layout, pages)?;
    *slot = Some(heap);
    Some(ptr)
}

fn dealloc_locked(heaps: &mut [Option<Heap>; MAX_HEAPS], ptr: NonNull<u8>, layout: Layout) {
    let address = ptr.addr().get() as u64;
    for slot in heaps.iter_mut() {
        let Some(heap) = slot.as_mut() else {
            continue;
        };
        if heap.contains(address) {
            let _ = heap.deallocate(ptr, layout);
            let _ = heap.shrink_trailing_with_hysteresis(Allocator::DEFAULT_UNMAP_HYSTERESIS_BYTES);
            if heap.pages() == 0 {
                *slot = None;
            }
            return;
        }
    }
}

/// Whole pages guaranteed to fit `layout` plus header and worst-case alignment
/// gap inside a fresh or extended block.
fn required_pages(layout: Layout) -> Option<u64> {
    let need = layout
        .size()
        .checked_next_multiple_of(core::mem::align_of::<usize>())?;
    let bytes = need
        .checked_add(2 * Allocator::OVERHEAD)?
        .checked_add(layout.align())?;
    u64::try_from(bytes.div_ceil(PAGE as usize)).ok()
}

fn remaining_quota_pages() -> u64 {
    let Ok(limit) = raw::query(Query::PageLimit) else {
        return 0;
    };
    let Ok(mapped) = raw::query(Query::MappedPages) else {
        return 0;
    };
    limit.saturating_sub(mapped)
}

fn grow_and_allocate(heap: &mut Heap, layout: Layout, pages: u64) -> Option<NonNull<u8>> {
    match heap.grow(pages) {
        Ok(()) => heap.allocate(layout).ok(),
        Err(Error::Map(runtime::Error::Full)) => {
            let remaining = remaining_quota_pages();
            if remaining == 0 || remaining >= pages {
                return None;
            }
            heap.grow(remaining).ok()?;
            match heap.allocate(layout) {
                Ok(ptr) => Some(ptr),
                Err(_) => {
                    let _ = heap.shrink_trailing();
                    None
                }
            }
        }
        Err(_) => None,
    }
}

fn reserve_and_allocate(layout: Layout, pages: u64) -> Option<(Heap, NonNull<u8>)> {
    let mut heap = match Heap::reserve(pages, true) {
        Ok(heap) => heap,
        Err(Error::Map(runtime::Error::Full)) => {
            let remaining = remaining_quota_pages();
            if remaining == 0 || remaining >= pages {
                return None;
            }
            Heap::reserve(remaining, true).ok()?
        }
        Err(_) => return None,
    };
    let ptr = heap.allocate(layout).ok()?;
    Some((heap, ptr))
}
