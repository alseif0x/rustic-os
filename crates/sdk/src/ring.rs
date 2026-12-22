// SPDX-License-Identifier: Apache-2.0
//! Lock-free Single-Producer Single-Consumer (SPSC) shared-memory ring buffer.
//!
//! Lays the [`rustic_abi::ring`] protocol over `N >= 2` contiguous 4 KiB pages
//! backed by a writable `VmoMapping` (on guest) or a page-aligned raw memory
//! region (for host testing).
//!
//! Synchronization uses Acquire/Release [`AtomicU64`] operations on page-0
//! `head` and `tail` counters, guaranteeing that producer payload writes happen
//! before consumer reads and consumer reads complete before slot reuse.

use core::marker::PhantomData;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU64, Ordering};
use rustic_abi::ring as abi;
pub use rustic_abi::ring::{
    CAPACITY_OFFSET, HEAD_OFFSET, HEADER_SIZE, MAGIC, MAGIC_OFFSET, MIN_PAGES, PAGE_SIZE,
    TAIL_OFFSET,
};
pub use rustic_abi::runtime::Error;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
use crate::vmo::VmoMapping;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Producer,
    Consumer,
}

/// One end (producer or consumer) of a lock-free SPSC shared-memory ring.
///
/// The lifetime `'a` ties the ring to its underlying `VmoMapping` or backing
/// allocation so the shared memory cannot be unmapped while the ring is live.
pub struct SharedRing<'a> {
    base: NonNull<u8>,
    capacity: usize,
    role: Role,
    _backing: PhantomData<&'a ()>,
}

// SAFETY: A `SharedRing` represents exclusive ownership of a single SPSC role
// (either the sole Producer or the sole Consumer) over a backing region live for
// `'a`, synchronized via Acquire/Release `AtomicU64` counters. It is intentionally
// `!Sync` so one endpoint cannot be shared concurrently across threads.
unsafe impl Send for SharedRing<'_> {}

impl<'a> SharedRing<'a> {
    /// Initializes page 0 of `mapping` as a fresh SPSC ring and returns its
    /// producer endpoint.
    ///
    /// Both producer and consumer require a writable mapping (`head` is written
    /// by the producer; `tail` is written by the consumer) spanning at least 2
    /// pages.
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    pub fn init_producer(mapping: &'a VmoMapping) -> Result<Self, Error> {
        if !mapping.writable() {
            return Err(Error::Denied);
        }
        // SAFETY: `mapping` is a writable VMO mapping valid for lifetime `'a`
        // and no conflicting producer initializes it simultaneously.
        unsafe { Self::init_producer_raw(mapping.as_non_null(), mapping.len()) }
    }

    /// Attaches to an SPSC ring previously initialized in `mapping` and returns
    /// its consumer endpoint.
    ///
    /// Returns [`Error::WouldBlock`] if the header magic is still zero (the
    /// producer has not finished [`Self::init_producer`] yet), [`Error::Invalid`]
    /// if the magic or capacity does not match, or [`Error::Denied`] if `mapping`
    /// is read-only.
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    pub fn attach_consumer(mapping: &'a VmoMapping) -> Result<Self, Error> {
        if !mapping.writable() {
            return Err(Error::Denied);
        }
        // SAFETY: `mapping` is a writable VMO mapping valid for lifetime `'a`
        // and is accessed as a single consumer synchronized via Acquire/Release.
        unsafe { Self::attach_consumer_raw(mapping.as_non_null(), mapping.len()) }
    }

    /// Initializes a raw page-aligned shared region (`len >= 8192`, page-multiple)
    /// as an SPSC ring producer.
    ///
    /// # Safety
    /// `base` must point to `len` readable, writable, initialized bytes that
    /// remain mapped and unaliased by any Rust `&`/`&mut` references for `'a`.
    /// At most one producer and one consumer may operate on the region at once.
    pub unsafe fn init_producer_raw(base: NonNull<u8>, len: usize) -> Result<Self, Error> {
        if !base.addr().get().is_multiple_of(abi::PAGE_SIZE) {
            return Err(Error::Address);
        }
        let capacity = abi::payload_capacity(len).ok_or(Error::Size)?;
        let ring = Self {
            base,
            capacity,
            role: Role::Producer,
            _backing: PhantomData,
        };
        ring.magic().store(0, Ordering::Relaxed);
        ring.head().store(0, Ordering::Relaxed);
        ring.tail().store(0, Ordering::Relaxed);
        ring.capacity_field()
            .store(capacity as u64, Ordering::Relaxed);
        // Release publishes `head`, `tail`, and `capacity` before `MAGIC` becomes visible.
        ring.magic().store(abi::MAGIC, Ordering::Release);
        Ok(ring)
    }

    /// Attaches to an initialized raw page-aligned SPSC ring as its consumer.
    ///
    /// # Safety
    /// `base` must point to `len` readable, writable, initialized bytes that
    /// remain mapped and unaliased by any Rust `&`/`&mut` references for `'a`.
    /// At most one producer and one consumer may operate on the region at once.
    pub unsafe fn attach_consumer_raw(base: NonNull<u8>, len: usize) -> Result<Self, Error> {
        if !base.addr().get().is_multiple_of(abi::PAGE_SIZE) {
            return Err(Error::Address);
        }
        let capacity = abi::payload_capacity(len).ok_or(Error::Size)?;
        let ring = Self {
            base,
            capacity,
            role: Role::Consumer,
            _backing: PhantomData,
        };
        let magic = ring.magic().load(Ordering::Acquire);
        if magic == 0 {
            return Err(Error::WouldBlock);
        }
        if magic != abi::MAGIC {
            return Err(Error::Invalid);
        }
        if ring.capacity_field().load(Ordering::Acquire) != capacity as u64 {
            return Err(Error::Invalid);
        }
        Ok(ring)
    }

    /// Payload capacity in bytes (`(N - 1) * 4096`).
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Snapshot of bytes currently readable in the ring.
    pub fn available_read(&self) -> usize {
        let head = self.head().load(Ordering::Acquire);
        let tail = self.tail().load(Ordering::Acquire);
        abi::available_read(head, tail, self.capacity)
    }

    /// Snapshot of free byte capacity currently writable in the ring.
    pub fn available_write(&self) -> usize {
        let head = self.head().load(Ordering::Acquire);
        let tail = self.tail().load(Ordering::Acquire);
        abi::available_write(head, tail, self.capacity)
    }

    /// Non-blocking write of up to `data.len()` bytes. Returns the byte count
    /// written (`0` if full, empty input, or called on a consumer endpoint).
    pub fn write(&mut self, data: &[u8]) -> usize {
        if self.role != Role::Producer || data.is_empty() {
            return 0;
        }
        let head = self.head().load(Ordering::Relaxed);
        let tail = self.tail().load(Ordering::Acquire);
        let free = abi::available_write(head, tail, self.capacity);
        let count = data.len().min(free);
        if count == 0 {
            return 0;
        }
        let Some(next_head) = head.checked_add(count as u64) else {
            return 0;
        };
        let ((off1, len1), (off2, len2)) = abi::ring_slices(head, count, self.capacity);
        let payload = self.payload_ptr();
        // SAFETY: `ring_slices` guarantees `off1 + len1 <= self.capacity` and
        // `off2 + len2 <= self.capacity`, both inside the `self.capacity`-byte
        // payload region of the backing buffer. Acquire on `tail` guarantees the
        // consumer has finished reading these slots. Using `ptr::copy` remains
        // sound even if `data` somehow aliases the same mapping.
        unsafe {
            core::ptr::copy(data.as_ptr(), payload.add(off1), len1);
            if len2 > 0 {
                core::ptr::copy(data.as_ptr().add(len1), payload.add(off2), len2);
            }
        }
        self.head().store(next_head, Ordering::Release);
        count
    }

    /// Non-blocking read of up to `out.len()` bytes. Returns the byte count
    /// read (`0` if empty, empty output buffer, or called on a producer endpoint).
    pub fn read(&mut self, out: &mut [u8]) -> usize {
        if self.role != Role::Consumer || out.is_empty() {
            return 0;
        }
        let tail = self.tail().load(Ordering::Relaxed);
        let head = self.head().load(Ordering::Acquire);
        let avail = abi::available_read(head, tail, self.capacity);
        let count = out.len().min(avail);
        if count == 0 {
            return 0;
        }
        let Some(next_tail) = tail.checked_add(count as u64) else {
            return 0;
        };
        let ((off1, len1), (off2, len2)) = abi::ring_slices(tail, count, self.capacity);
        let payload = self.payload_ptr();
        // SAFETY: `ring_slices` guarantees both sub-ranges lie within the
        // `self.capacity`-byte payload region, and Acquire on `head` guarantees
        // the producer has published these bytes and will not overwrite them
        // until `tail` advances with Release below.
        unsafe {
            core::ptr::copy(payload.add(off1), out.as_mut_ptr(), len1);
            if len2 > 0 {
                core::ptr::copy(payload.add(off2), out.as_mut_ptr().add(len1), len2);
            }
        }
        self.tail().store(next_tail, Ordering::Release);
        count
    }

    /// Writes all bytes of `data`, yielding whenever the ring is full until the
    /// consumer drains space.
    pub fn write_all(&mut self, data: &[u8]) -> Result<(), Error> {
        if self.role != Role::Producer {
            return Err(Error::Denied);
        }
        let mut written = 0;
        while written < data.len() {
            let n = self.write(&data[written..]);
            if n == 0 {
                yield_turn();
            } else {
                written += n;
            }
        }
        Ok(())
    }

    /// Reads exactly `out.len()` bytes, yielding whenever the ring is empty
    /// until the producer writes more bytes.
    pub fn read_exact(&mut self, out: &mut [u8]) -> Result<(), Error> {
        if self.role != Role::Consumer {
            return Err(Error::Denied);
        }
        let mut read = 0;
        while read < out.len() {
            let n = self.read(&mut out[read..]);
            if n == 0 {
                yield_turn();
            } else {
                read += n;
            }
        }
        Ok(())
    }

    fn atomic(&self, offset: usize) -> &AtomicU64 {
        debug_assert!(offset + core::mem::size_of::<AtomicU64>() <= abi::HEADER_SIZE);
        debug_assert!(offset.is_multiple_of(core::mem::align_of::<AtomicU64>()));
        // SAFETY: Constructors verified `self.base` is 4096-byte aligned and valid
        // for at least `HEADER_SIZE + self.capacity` bytes for lifetime `'a`.
        // Every header offset is 64-byte aligned within page 0 and accessed solely
        // via `AtomicU64`.
        unsafe { &*self.base.as_ptr().add(offset).cast::<AtomicU64>() }
    }

    fn head(&self) -> &AtomicU64 {
        self.atomic(abi::HEAD_OFFSET)
    }

    fn tail(&self) -> &AtomicU64 {
        self.atomic(abi::TAIL_OFFSET)
    }

    fn capacity_field(&self) -> &AtomicU64 {
        self.atomic(abi::CAPACITY_OFFSET)
    }

    fn magic(&self) -> &AtomicU64 {
        self.atomic(abi::MAGIC_OFFSET)
    }

    fn payload_ptr(&self) -> *mut u8 {
        // SAFETY: Constructors verified `len == HEADER_SIZE + self.capacity`, so
        // `base + HEADER_SIZE` points to the start of the payload region.
        unsafe { self.base.as_ptr().add(abi::HEADER_SIZE) }
    }
}

fn yield_turn() {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        // SAFETY: THREAD_YIELD takes zero integer arguments and borrows no memory.
        let _ = unsafe { crate::arch::call(rustic_abi::thread::YIELD, 0, 0, 0) };
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        core::hint::spin_loop();
    }
}
