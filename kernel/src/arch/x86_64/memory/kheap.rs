// SPDX-License-Identifier: Apache-2.0
//! Encapsulated Ring-0 `#[global_allocator]` over a static `.bss` bootstrap
//! arena plus optional HHDM-mapped physical frame expansion.
//!
//! All free-list policy lives in the unsafe-free [`rustic_kernel::memory::kheap`]
//! module; this file only synchronizes access with an IRQ-masked spinlock and
//! bridges raw backing memory to `GlobalAlloc`.
use crate::arch::interrupts::Mask;
use core::{
    alloc::{GlobalAlloc, Layout},
    cell::UnsafeCell,
    sync::atomic::{AtomicBool, Ordering},
};
use rustic_kernel::memory::kheap::{self, KHeap, Stats};

/// Immediate static `.bss` arena available before `Memory::initialize` runs.
pub(super) const BOOTSTRAP_BYTES: usize = 2 * 1024 * 1024;
/// Upper bound on additional HHDM-mapped RAM added via `Memory::grow_kernel_heap`.
pub(super) const MAX_GROW_BYTES: usize = 64 * 1024 * 1024;
/// Largest single contiguous frame run requested from `FrameAllocator`.
pub(super) const MAX_CONTIGUOUS_PAGES: usize = 128;
/// Free-bytes low-water threshold that triggers out-of-lock dynamic kernel heap growth.
pub(super) const LOW_WATER_BYTES: usize = 1024 * 1024;
/// Incremental dynamic heap expansion quantum (2 MiB = 512 x 4 KiB pages).
pub(super) const DYNAMIC_GROW_PAGES: usize = 512;

const MAX_RANGES: usize = 8192;
const MAX_REGIONS: usize = 256;

/// Armed only in interactive/desktop modes so `BootMode::Ok` tests retain exact
/// bootstrap heap capacity and `free_before == free_after` frame assertions.
static DYNAMIC_GROWTH_ENABLED: AtomicBool = AtomicBool::new(false);
/// Lock-free hint set by `KernelAllocator::alloc` when free heap bytes drop below
/// `LOW_WATER_BYTES` or an allocation fails. Consumed out-of-lock in `smp_sched`
/// before acquiring `MEM_LOCK (5)` so `ALLOCATOR (6) -> MEM_LOCK (5)` inversion
/// can NEVER occur.
static NEEDS_GROWTH: AtomicBool = AtomicBool::new(false);

#[repr(C, align(4096))]
struct BootstrapArena(UnsafeCell<[u8; BOOTSTRAP_BYTES]>);

// SAFETY: Access to sub-ranges of `BootstrapArena` is exclusively arbitrated by
// `KernelAllocator`'s IRQ-masked spinlock. Distinct live allocations never
// overlap, and the arena is permanently mapped RW/NX in kernel `.bss`.
unsafe impl Sync for BootstrapArena {}

static BOOTSTRAP: BootstrapArena = BootstrapArena(UnsafeCell::new([0; BOOTSTRAP_BYTES]));

struct HeapState {
    heap: KHeap<MAX_RANGES, MAX_REGIONS>,
    bootstrapped: bool,
    grown_bytes: usize,
}

impl HeapState {
    const fn new() -> Self {
        Self {
            heap: KHeap::new(),
            bootstrapped: false,
            grown_bytes: 0,
        }
    }

    fn ensure_bootstrapped(&mut self) {
        if !self.bootstrapped {
            let base = BOOTSTRAP.0.get().cast::<u8>().expose_provenance();
            self.heap
                .add_region(base, BOOTSTRAP_BYTES)
                .expect("static kernel bootstrap heap arena");
            self.bootstrapped = true;
        }
    }
}

struct KernelAllocator {
    locked: AtomicBool,
    state: UnsafeCell<HeapState>,
}

// SAFETY: Every access to `state` holds `locked` with maskable interrupts
// disabled via `Mask`, preventing concurrent mutation across CPUs or IRQs.
unsafe impl Sync for KernelAllocator {}

struct LockGuard<'a> {
    allocator: &'a KernelAllocator,
    _mask: Mask,
}

impl LockGuard<'_> {
    fn state_mut(&mut self) -> &mut HeapState {
        // SAFETY: This guard exclusively holds `allocator.locked` with IF=0.
        unsafe { &mut *self.allocator.state.get() }
    }
}

impl Drop for LockGuard<'_> {
    fn drop(&mut self) {
        // Released before `_mask` drops and restores IF.
        self.allocator.locked.store(false, Ordering::Release);
    }
}

impl KernelAllocator {
    const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
            state: UnsafeCell::new(HeapState::new()),
        }
    }

    fn lock(&self) -> LockGuard<'_> {
        let mask = loop {
            let mask = Mask::acquire();
            if self
                .locked
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                break mask;
            }
            let outer_if_disabled = !mask.was_enabled();
            // Restore caller IF between failed CAS attempts so CPU 0 keeps servicing
            // `VECTOR_BSP_TICK` and TLB shootdown IPIs while waiting on heap contention.
            drop(mask);
            while self.locked.load(Ordering::Relaxed) {
                if outer_if_disabled {
                    let _ = crate::arch::smp::service_pending_shootdown();
                }
                core::hint::spin_loop();
            }
        };
        LockGuard {
            allocator: self,
            _mask: mask,
        }
    }
}

// SAFETY: `KernelAllocator` serializes every `alloc` and `dealloc` through an
// IRQ-masked spinlock. Returned non-null pointers lie inside permanently mapped
// RW/NX kernel RAM (either `.bss` or HHDM frames transferred via `expand`),
// satisfy `layout`, and remain exclusive until returned to `dealloc`.
unsafe impl GlobalAlloc for KernelAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let mut guard = self.lock();
        let state = guard.state_mut();
        state.ensure_bootstrapped();
        let res = state.heap.allocate(layout.size(), layout.align());
        // Lock-order invariant: `KernelAllocator` is the leaf lock (Level 6 > `MEM_LOCK` Level 5).
        // Never touch `MEM_LOCK` from inside `GlobalAlloc::alloc`; publish an atomic hint
        // consumed at a zero-lock boundary in `smp_sched::complete_slice` instead.
        if DYNAMIC_GROWTH_ENABLED.load(Ordering::Relaxed)
            && state.grown_bytes < MAX_GROW_BYTES
            && (res.is_err() || state.heap.free_bytes() < LOW_WATER_BYTES)
        {
            NEEDS_GROWTH.store(true, Ordering::Release);
        }
        match res {
            Ok(address) => core::ptr::with_exposed_provenance_mut(address),
            Err(_) => core::ptr::null_mut(),
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() {
            return;
        }
        let mut guard = self.lock();
        let state = guard.state_mut();
        state.ensure_bootstrapped();
        let _ = state
            .heap
            .deallocate(ptr.addr(), layout.size(), layout.align());
    }
}

#[global_allocator]
static ALLOCATOR: KernelAllocator = KernelAllocator::new();

pub(super) fn can_expand(regions: usize, bytes: usize) -> bool {
    let mut guard = ALLOCATOR.lock();
    let state = guard.state_mut();
    state.ensure_bootstrapped();
    state
        .grown_bytes
        .checked_add(bytes)
        .is_some_and(|total| total <= MAX_GROW_BYTES)
        && state.heap.can_add_regions(regions)
}

/// Permanently adds `[base, base + len)` to the global kernel heap.
///
/// # Safety
/// `base .. base + len` must be exclusively owned, initialized, RW/NX kernel
/// RAM mapped for `'static` with no live aliases and never returned to the
/// physical frame allocator afterwards.
pub(super) unsafe fn expand(base: *mut u8, len: usize) -> Result<usize, kheap::Error> {
    let mut guard = ALLOCATOR.lock();
    let state = guard.state_mut();
    state.ensure_bootstrapped();
    let next = state
        .grown_bytes
        .checked_add(len)
        .filter(|total| *total <= MAX_GROW_BYTES)
        .ok_or(kheap::Error::RegionsFull)?;
    let added = state.heap.add_region(base.expose_provenance(), len)?;
    state.grown_bytes = next;
    Ok(added)
}

pub(super) fn stats() -> Stats {
    let mut guard = ALLOCATOR.lock();
    let state = guard.state_mut();
    state.ensure_bootstrapped();
    state.heap.stats()
}

pub(super) fn enable_dynamic_growth() {
    DYNAMIC_GROWTH_ENABLED.store(true, Ordering::Release);
}

#[inline]
pub(super) fn needs_growth() -> bool {
    DYNAMIC_GROWTH_ENABLED.load(Ordering::Relaxed) && NEEDS_GROWTH.load(Ordering::Acquire)
}

pub(super) fn clear_growth_hint() {
    NEEDS_GROWTH.store(false, Ordering::Release);
}
