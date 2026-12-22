// SPDX-License-Identifier: Apache-2.0
//! Pure worker-thread stack slot allocator and user address validation.
//!
//! Worker stacks occupy `0x7000_0000..0x7F00_0000`, strictly disjoint from the
//! ELF image, the heap window (`0x1000_0000..0x1400_0000`), the VMO window
//! (`0x2000_0000..0x4000_0000`), and the main thread's stack guard below
//! `0x8000_0000`. Each slot reserves 1 unmapped guard page below 16 mapped
//! stack pages (64 KiB, stride `0x1_1000`).
use crate::memory::PAGE_SIZE;
use rustic_abi::thread::{MAX_THREADS_PER_PROCESS, THREAD_STACK_PAGES};

/// First address of the worker-thread stack window.
pub const WINDOW_BASE: u64 = 0x7000_0000;
/// Exclusive upper bound of the worker-thread stack window.
pub const WINDOW_END: u64 = 0x7F00_0000;
/// Mapped stack pages per worker thread (64 KiB).
pub const STACK_PAGES: u64 = THREAD_STACK_PAGES;
/// Unmapped guard pages placed immediately below each worker stack.
pub const GUARD_PAGES: u64 = 1;
/// Total virtual pages per slot (guard + stack).
pub const SLOT_PAGES: u64 = STACK_PAGES + GUARD_PAGES;
/// Byte stride between adjacent worker stack slots (`0x1_1000`).
pub const SLOT_STRIDE: u64 = SLOT_PAGES * PAGE_SIZE;
/// Maximum concurrent worker threads in one process (main thread + 31 workers = 32).
pub const MAX_WORKER_THREADS: usize = MAX_THREADS_PER_PROCESS - 1;

const _: () = assert!(MAX_WORKER_THREADS == 31);
const _: () = assert!(SLOT_STRIDE == 0x1_1000);
const _: () = assert!(WINDOW_BASE + (MAX_WORKER_THREADS as u64) * SLOT_STRIDE <= WINDOW_END);
const _: () = assert!(WINDOW_END <= crate::process::elf::STACK_GUARD);

/// Pure validation errors for worker stack slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// All [`MAX_WORKER_THREADS`] worker stack slots are already allocated.
    Full,
    /// Slot index out of range or not currently allocated.
    Invalid,
}

/// One allocated worker-thread stack slot inside [`WINDOW_BASE`]..[`WINDOW_END`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StackSlot(usize);

impl StackSlot {
    /// Zero-based slot index in `0..MAX_WORKER_THREADS`.
    pub const fn index(self) -> usize {
        self.0
    }

    /// Base virtual address of this slot's unmapped guard page.
    pub const fn guard_page(self) -> u64 {
        WINDOW_BASE + (self.0 as u64) * SLOT_STRIDE
    }

    /// Lowest mapped page address of this worker stack.
    pub const fn stack_base(self) -> u64 {
        self.guard_page() + GUARD_PAGES * PAGE_SIZE
    }

    /// Exclusive top virtual address of this worker stack (`stack_base + 16 * 4096`).
    pub const fn stack_top(self) -> u64 {
        self.stack_base() + STACK_PAGES * PAGE_SIZE
    }

    /// Initial x86_64 SysV ABI entry stack pointer (`stack_top - 8`, `RSP % 16 == 8`).
    ///
    /// Entering a Rust `extern "C" fn(u64) -> !` directly via `IRETQ` requires
    /// `RSP % 16 == 8` (matching what `call` produces) so 16-byte SSE stack
    /// spills stay aligned. The zeroed word at `[initial_rsp]` also acts as a
    /// null return address if a buggy entry ever executes `ret`.
    pub const fn initial_rsp(self) -> u64 {
        self.stack_top() - 8
    }

    /// Number of mapped stack pages belonging to this slot.
    pub const fn stack_pages(self) -> u64 {
        STACK_PAGES
    }
}

/// Bitmask owner of the 31 worker stack slots for one process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StackPool {
    used: u32,
}

impl StackPool {
    pub const fn new() -> Self {
        Self { used: 0 }
    }

    /// Allocate the lowest free worker stack slot.
    pub fn allocate(&mut self) -> Result<StackSlot, Error> {
        for index in 0..MAX_WORKER_THREADS {
            let bit = 1u32 << index;
            if self.used & bit == 0 {
                self.used |= bit;
                return Ok(StackSlot(index));
            }
        }
        Err(Error::Full)
    }

    /// Release a previously allocated worker stack slot.
    pub fn release(&mut self, slot: StackSlot) -> Result<(), Error> {
        if slot.0 >= MAX_WORKER_THREADS {
            return Err(Error::Invalid);
        }
        let bit = 1u32 << slot.0;
        if self.used & bit == 0 {
            return Err(Error::Invalid);
        }
        self.used &= !bit;
        Ok(())
    }

    /// Number of currently allocated worker stack slots.
    pub const fn active_count(&self) -> usize {
        self.used.count_ones() as usize
    }

    /// True iff `slot` is currently allocated in this pool.
    pub const fn is_allocated(&self, slot: StackSlot) -> bool {
        slot.0 < MAX_WORKER_THREADS && (self.used & (1u32 << slot.0)) != 0
    }
}

/// True iff `addr` is zero (TLS cleared) or a lower-half canonical user address
/// above the unmapped null guard page (`0 || 4096..(1 << 47)`).
pub const fn canonical_user(addr: u64) -> bool {
    addr == 0 || (addr >= PAGE_SIZE && addr < (1u64 << 47))
}

/// True iff `addr` is a non-zero lower-half canonical user address above the
/// unmapped null guard page (`4096..(1 << 47)`).
pub const fn valid_entry(addr: u64) -> bool {
    addr >= PAGE_SIZE && addr < (1u64 << 47)
}
