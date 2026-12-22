// SPDX-License-Identifier: Apache-2.0
use rustic_kernel::memory::kheap::{Error, KHeap, MIN_ALIGN};

#[test]
fn allocates_aligned_blocks_and_coalesces_across_all_neighbors() {
    let mut heap = KHeap::<32, 4>::new();
    let usable = heap.add_region(0x1000_0000, 16 * 1024).unwrap();
    assert_eq!(usable, 16 * 1024);

    for align in [1, 8, 16, 64, 256, 4096] {
        let a = heap.allocate(17, align).unwrap();
        let b = heap.allocate(100, align).unwrap();
        let c = heap.allocate(4096, align).unwrap();
        let expected_align = align.max(MIN_ALIGN);
        assert!(a.is_multiple_of(expected_align));
        assert!(b.is_multiple_of(expected_align));
        assert!(c.is_multiple_of(expected_align));
        assert_ne!(a, b);
        assert_ne!(b, c);
        assert_ne!(a, c);
        // Release middle first, then outer blocks to exercise both-sided coalescing.
        heap.deallocate(b, 100, align).unwrap();
        heap.deallocate(a, 17, align).unwrap();
        heap.deallocate(c, 4096, align).unwrap();
        let stats = heap.stats();
        assert_eq!(stats.used, 0);
        assert_eq!(stats.free, 16 * 1024);
        assert_eq!(stats.largest_free, 16 * 1024);
        assert_eq!(stats.allocations, 0);
        assert_eq!(stats.free_runs, 1);
    }
    assert!(heap.stats().peak_used > 0);
}

#[test]
fn coalesced_neighbors_satisfy_larger_request_and_preserve_accounting() {
    let mut heap = KHeap::<64, 2>::new();
    heap.add_region(0x2000_0000, 1024).unwrap();

    let mut addrs = Vec::new();
    for _ in 0..8 {
        addrs.push(heap.allocate(128, 16).unwrap());
    }
    assert_eq!(heap.stats().free, 0);
    assert_eq!(heap.allocate(16, 16), Err(Error::Exhausted));

    // Free two non-adjacent slots: 256 free bytes exist, but no contiguous 256-byte run.
    heap.deallocate(addrs[1], 128, 16).unwrap();
    heap.deallocate(addrs[3], 128, 16).unwrap();
    assert_eq!(heap.stats().free, 256);
    assert_eq!(heap.stats().largest_free, 128);
    assert_eq!(heap.stats().free_runs, 2);
    assert_eq!(heap.allocate(256, 16), Err(Error::Exhausted));

    // Freeing the bridge slot merges all three into a single 384-byte run.
    heap.deallocate(addrs[2], 128, 16).unwrap();
    assert_eq!(heap.stats().largest_free, 384);
    assert_eq!(heap.stats().free_runs, 1);
    let merged = heap.allocate(384, 16).unwrap();
    assert_eq!(merged, addrs[1]);
    assert_eq!(heap.stats().free, 0);

    heap.deallocate(merged, 384, 16).unwrap();
    for &addr in &addrs {
        if addr != addrs[1] && addr != addrs[2] && addr != addrs[3] {
            heap.deallocate(addr, 128, 16).unwrap();
        }
    }
    let final_stats = heap.stats();
    assert_eq!(final_stats.used, 0);
    assert_eq!(final_stats.free, 1024);
    assert_eq!(final_stats.allocations, 0);
    assert_eq!(final_stats.free_runs, 1);
}

#[test]
fn trims_unaligned_regions_and_never_coalesces_across_separate_regions() {
    let mut heap = KHeap::<16, 4>::new();
    // Unaligned region start/end are trimmed inward to MIN_ALIGN boundaries:
    // [0x3000_0003, 0x3000_0083) trims to [0x3000_0010, 0x3000_0080) = 112 B.
    let usable = heap.add_region(0x3000_0003, 128).unwrap();
    assert_eq!(usable, 112);
    assert_eq!(heap.allocate(112, 16), Ok(0x3000_0010));
    heap.deallocate(0x3000_0010, 112, 16).unwrap();

    // Two adjacent registered regions must never merge into a single cross-region span.
    let mut adjacent = KHeap::<16, 4>::new();
    adjacent.add_region(0x4000_0000, 256).unwrap();
    adjacent.add_region(0x4000_0100, 256).unwrap();
    assert_eq!(adjacent.stats().regions, 2);
    assert_eq!(adjacent.stats().capacity, 512);
    assert_eq!(adjacent.stats().largest_free, 256);
    assert_eq!(adjacent.allocate(300, 16), Err(Error::Exhausted));

    let first = adjacent.allocate(256, 16).unwrap();
    let second = adjacent.allocate(256, 16).unwrap();
    assert_eq!(first, 0x4000_0000);
    assert_eq!(second, 0x4000_0100);
    adjacent.deallocate(first, 256, 16).unwrap();
    adjacent.deallocate(second, 256, 16).unwrap();
    assert_eq!(adjacent.stats().free_runs, 2);
    assert_eq!(adjacent.stats().largest_free, 256);
    assert_eq!(adjacent.allocate(300, 16), Err(Error::Exhausted));
}

#[test]
fn rejects_invalid_layouts_regions_overlaps_foreign_and_double_frees() {
    let mut heap = KHeap::<8, 2>::new();
    assert_eq!(heap.add_region(0, 4096), Err(Error::InvalidRegion));
    assert_eq!(heap.add_region(0x1000, 0), Err(Error::InvalidRegion));
    assert_eq!(heap.add_region(0x1001, 16), Err(Error::InvalidRegion));
    assert_eq!(
        heap.add_region(usize::MAX - 8, 32),
        Err(Error::InvalidRegion)
    );

    heap.add_region(0x5000_0000, 1024).unwrap();
    assert_eq!(heap.add_region(0x5000_0000, 64), Err(Error::Overlap));
    assert_eq!(heap.add_region(0x5000_0200, 1024), Err(Error::Overlap));
    assert_eq!(heap.add_region(0x4fff_ff00, 512), Err(Error::Overlap));

    heap.add_region(0x6000_0000, 1024).unwrap();
    assert!(!heap.can_add_regions(1));
    assert_eq!(heap.add_region(0x7000_0000, 1024), Err(Error::RegionsFull));

    assert_eq!(heap.allocate(0, 16), Err(Error::InvalidLayout));
    assert_eq!(heap.allocate(16, 0), Err(Error::InvalidLayout));
    assert_eq!(heap.allocate(16, 24), Err(Error::InvalidLayout));
    assert_eq!(heap.allocate(usize::MAX, 16), Err(Error::InvalidLayout));

    let ptr = heap.allocate(64, 32).unwrap();
    let before = heap.stats();
    assert_eq!(heap.deallocate(0, 64, 32), Err(Error::Unowned));
    assert_eq!(heap.deallocate(0x8000_0000, 64, 32), Err(Error::Unowned));
    assert_eq!(heap.deallocate(ptr + 16, 64, 32), Err(Error::Unowned));
    assert_eq!(heap.stats(), before);

    heap.deallocate(ptr, 64, 32).unwrap();
    let after_free = heap.stats();
    assert_eq!(heap.deallocate(ptr, 64, 32), Err(Error::DoubleFree));
    assert_eq!(heap.stats(), after_free);
}

#[test]
fn reports_metadata_full_cleanly_without_corrupting_state() {
    let mut heap = KHeap::<2, 2>::new();
    heap.add_region(0x9000_0000, 1024).unwrap();
    let a = heap.allocate(64, 16).unwrap();
    let b = heap.allocate(64, 16).unwrap();
    let c = heap.allocate(64, 16).unwrap();
    let d = heap.allocate(64, 16).unwrap();
    // Currently 1 free run (the trailing 768 bytes).
    assert_eq!(heap.stats().free_runs, 1);
    // Freeing `a` creates a second disjoint free run (table now full at 2/2).
    heap.deallocate(a, 64, 16).unwrap();
    assert_eq!(heap.stats().free_runs, 2);
    // Freeing `c` would require a 3rd disjoint free run -> MetadataFull, state unchanged.
    assert_eq!(heap.deallocate(c, 64, 16), Err(Error::MetadataFull));
    assert_eq!(heap.stats().allocations, 3);
    // Freeing `b` merges with `a` (no new slot needed) and then `c` and `d` coalesce cleanly.
    heap.deallocate(b, 64, 16).unwrap();
    heap.deallocate(c, 64, 16).unwrap();
    heap.deallocate(d, 64, 16).unwrap();
    assert_eq!(heap.stats().used, 0);
    assert_eq!(heap.stats().free, 1024);
    assert_eq!(heap.stats().free_runs, 1);
}

#[test]
fn slice_backed_addresses_round_trip_real_bytes() {
    let mut backing = vec![0u8; 8192];
    let base = backing.as_ptr().addr();
    let mut heap = KHeap::<32, 2>::new();
    let usable = heap.add_region(base, backing.len()).unwrap();
    assert!(usable >= backing.len() - 2 * MIN_ALIGN);

    let first = heap.allocate(1024, 64).unwrap();
    let second = heap.allocate(2048, 256).unwrap();
    let first_off = first - base;
    let second_off = second - base;
    backing[first_off..first_off + 1024].fill(0xaa);
    backing[second_off..second_off + 2048].fill(0xbb);
    assert!(
        backing[first_off..first_off + 1024]
            .iter()
            .all(|b| *b == 0xaa)
    );
    assert!(
        backing[second_off..second_off + 2048]
            .iter()
            .all(|b| *b == 0xbb)
    );
    heap.deallocate(first, 1024, 64).unwrap();
    heap.deallocate(second, 2048, 256).unwrap();
    assert_eq!(heap.stats().used, 0);
    assert_eq!(heap.stats().free, usable);
}
