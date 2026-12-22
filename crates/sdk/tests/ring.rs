// SPDX-License-Identifier: Apache-2.0
//! Host tests for [`rustic_sdk::ring::SharedRing`] over page-aligned backing
//! storage, including single-threaded wrap-around and real multi-threaded SPSC
//! concurrent streaming.

use core::cell::UnsafeCell;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU64, Ordering};
use rustic_sdk::ring::{CAPACITY_OFFSET, Error, MAGIC_OFFSET, PAGE_SIZE, SharedRing};

#[repr(C, align(4096))]
struct RingBacking<const BYTES: usize>(UnsafeCell<[u8; BYTES]>);

// SAFETY: Tests attach at most one Producer and one Consumer `SharedRing` to a
// `RingBacking`, synchronizing all concurrent accesses via Acquire/Release atomics.
unsafe impl<const BYTES: usize> Sync for RingBacking<BYTES> {}

impl<const BYTES: usize> RingBacking<BYTES> {
    fn boxed() -> Box<Self> {
        Box::new(Self(UnsafeCell::new([0u8; BYTES])))
    }

    fn as_non_null(&self) -> NonNull<u8> {
        NonNull::new(self.0.get().cast::<u8>()).expect("non-null backing")
    }
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(37).wrapping_add(13)) ^ (i >> 8)) as u8)
        .collect()
}

#[test]
fn rejects_misaligned_undersized_uninitialized_and_corrupt_rings() {
    let backing = RingBacking::<16_384>::boxed();
    let base = backing.as_non_null();

    // Unaligned pointer rejected.
    // SAFETY: `base + 64` lies inside `backing`; constructor rejects before dereferencing.
    let unaligned = NonNull::new(unsafe { base.as_ptr().add(64) }).unwrap();
    // SAFETY: Backing lives through the call; alignment check fails before access.
    let err = unsafe { SharedRing::init_producer_raw(unaligned, 8192) }.err();
    assert_eq!(err, Some(Error::Address));
    // SAFETY: Backing lives through the call; alignment check fails before access.
    let err = unsafe { SharedRing::attach_consumer_raw(unaligned, 8192) }.err();
    assert_eq!(err, Some(Error::Address));

    // Undersized and misaligned byte lengths rejected.
    for bad_len in [0, 4096, 8192 + 64] {
        // SAFETY: Size validation rejects before accessing out-of-bounds memory.
        let err = unsafe { SharedRing::init_producer_raw(base, bad_len) }.err();
        assert_eq!(err, Some(Error::Size));
    }

    // Zeroed page 0 means producer has not initialized yet -> WouldBlock.
    // SAFETY: `backing` owns 16_384 aligned initialized bytes.
    let err = unsafe { SharedRing::attach_consumer_raw(base, 16_384) }.err();
    assert_eq!(err, Some(Error::WouldBlock));

    // Corrupt magic -> Invalid.
    // SAFETY: `MAGIC_OFFSET` is 64-byte aligned inside page 0 of `backing`.
    unsafe {
        (*base.as_ptr().add(MAGIC_OFFSET).cast::<AtomicU64>())
            .store(0xdead_beef, Ordering::Release);
    }
    // SAFETY: `backing` owns 16_384 aligned initialized bytes.
    let err = unsafe { SharedRing::attach_consumer_raw(base, 16_384) }.err();
    assert_eq!(err, Some(Error::Invalid));

    // Valid producer init, then mismatched consumer size -> Invalid.
    // SAFETY: Single producer over `backing` for this scope.
    let _producer = unsafe { SharedRing::init_producer_raw(base, 16_384) }.unwrap();
    // SAFETY: Single consumer checking header over first 8192 bytes of `backing`.
    let err = unsafe { SharedRing::attach_consumer_raw(base, 8192) }.err();
    assert_eq!(err, Some(Error::Invalid));

    // Tampered capacity field -> Invalid.
    // SAFETY: `CAPACITY_OFFSET` is 64-byte aligned inside page 0 of `backing`.
    unsafe {
        (*base.as_ptr().add(CAPACITY_OFFSET).cast::<AtomicU64>()).store(4096, Ordering::Release);
    }
    // SAFETY: `backing` owns 16_384 aligned initialized bytes.
    let err = unsafe { SharedRing::attach_consumer_raw(base, 16_384) }.err();
    assert_eq!(err, Some(Error::Invalid));
}

#[test]
fn single_threaded_fill_wrap_and_role_enforcement() {
    const TOTAL_BYTES: usize = 4 * PAGE_SIZE; // 1 header page + 3 payload pages (12_288 B)
    const CAP: usize = 3 * PAGE_SIZE;
    let backing = RingBacking::<TOTAL_BYTES>::boxed();
    let base = backing.as_non_null();

    // SAFETY: `backing` outlives both endpoints; one producer + one consumer.
    let mut producer = unsafe { SharedRing::init_producer_raw(base, TOTAL_BYTES) }.unwrap();
    // SAFETY: `backing` was initialized above and outlives `consumer`.
    let mut consumer = unsafe { SharedRing::attach_consumer_raw(base, TOTAL_BYTES) }.unwrap();

    assert_eq!(producer.capacity(), CAP);
    assert_eq!(consumer.capacity(), CAP);
    assert_eq!(producer.available_write(), CAP);
    assert_eq!(consumer.available_read(), 0);

    // Role enforcement: consumer cannot write, producer cannot read.
    let mut scratch = [0u8; 16];
    assert_eq!(producer.read(&mut scratch), 0);
    assert_eq!(producer.read_exact(&mut scratch), Err(Error::Denied));
    assert_eq!(consumer.write(&scratch), 0);
    assert_eq!(consumer.write_all(&scratch), Err(Error::Denied));

    // Fill to exact capacity, verify full backpressure, then drain and wrap.
    let full = pattern(CAP + 64);
    assert_eq!(producer.write(&full), CAP);
    assert_eq!(producer.available_write(), 0);
    assert_eq!(producer.write(&full[..1]), 0);
    assert_eq!(consumer.available_read(), CAP);

    let mut out = vec![0u8; 5000];
    assert_eq!(consumer.read(&mut out), 5000);
    assert_eq!(out, full[..5000]);
    assert_eq!(producer.available_write(), 5000);

    // Write another 5000 bytes (wraps past end of 12_288-byte payload).
    let tail_data = pattern(5000);
    assert_eq!(producer.write(&tail_data), 5000);
    assert_eq!(producer.available_write(), 0);

    let mut rest_first = vec![0u8; CAP - 5000];
    assert_eq!(consumer.read(&mut rest_first), CAP - 5000);
    assert_eq!(rest_first, full[5000..CAP]);

    let mut wrapped = vec![0u8; 5000];
    assert_eq!(consumer.read(&mut wrapped), 5000);
    assert_eq!(wrapped, tail_data);
    assert_eq!(consumer.available_read(), 0);
    assert_eq!(producer.available_write(), CAP);
}

#[test]
fn concurrent_spsc_streams_256_kib_over_non_power_of_two_4_page_ring() {
    const TOTAL_BYTES: usize = 4 * PAGE_SIZE; // 12 KiB payload (same layout as guest probe)
    const STREAM_LEN: usize = 256 * 1024;
    let backing = RingBacking::<TOTAL_BYTES>::boxed();
    let base = backing.as_non_null();
    let expected = pattern(STREAM_LEN);

    // SAFETY: `backing` outlives the scoped threads; exactly one producer and one consumer.
    let mut producer = unsafe { SharedRing::init_producer_raw(base, TOTAL_BYTES) }.unwrap();
    // SAFETY: `backing` is initialized and outlives the scoped consumer thread.
    let mut consumer = unsafe { SharedRing::attach_consumer_raw(base, TOTAL_BYTES) }.unwrap();

    let received = std::thread::scope(|scope| {
        let src = expected.as_slice();
        let prod = scope.spawn(move || {
            let chunk_sizes = [1usize, 7, 13, 64, 509, 4096, 5000, 12_288];
            let mut offset = 0;
            let mut step = 0;
            while offset < src.len() {
                let len = chunk_sizes[step % chunk_sizes.len()].min(src.len() - offset);
                producer.write_all(&src[offset..offset + len]).unwrap();
                offset += len;
                step += 1;
            }
            producer
        });

        let cons = scope.spawn(move || {
            let chunk_sizes = [3usize, 19, 127, 1024, 3000, 7777];
            let mut out = vec![0u8; STREAM_LEN];
            let mut offset = 0;
            let mut step = 0;
            while offset < out.len() {
                let len = chunk_sizes[step % chunk_sizes.len()].min(out.len() - offset);
                consumer.read_exact(&mut out[offset..offset + len]).unwrap();
                offset += len;
                step += 1;
            }
            (out, consumer)
        });

        let producer = prod.join().unwrap();
        let (out, consumer) = cons.join().unwrap();
        assert_eq!(producer.available_write(), 3 * PAGE_SIZE);
        assert_eq!(consumer.available_read(), 0);
        out
    });

    assert_eq!(received, expected);
}

#[test]
fn concurrent_spsc_streams_64_kib_over_minimum_2_page_ring() {
    const TOTAL_BYTES: usize = 2 * PAGE_SIZE; // 4 KiB payload (minimum N = 2)
    const STREAM_LEN: usize = 64 * 1024;
    let backing = RingBacking::<TOTAL_BYTES>::boxed();
    let base = backing.as_non_null();
    let expected = pattern(STREAM_LEN);

    // SAFETY: `backing` outlives both scoped threads; single producer + single consumer.
    let mut producer = unsafe { SharedRing::init_producer_raw(base, TOTAL_BYTES) }.unwrap();
    // SAFETY: `backing` is initialized and outlives the scoped consumer thread.
    let mut consumer = unsafe { SharedRing::attach_consumer_raw(base, TOTAL_BYTES) }.unwrap();

    let received = std::thread::scope(|scope| {
        let src = expected.as_slice();
        let prod = scope.spawn(move || {
            producer.write_all(src).unwrap();
        });
        let cons = scope.spawn(move || {
            let mut out = vec![0u8; STREAM_LEN];
            consumer.read_exact(&mut out).unwrap();
            out
        });
        prod.join().unwrap();
        cons.join().unwrap()
    });

    assert_eq!(received, expected);
}
