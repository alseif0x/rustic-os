// SPDX-License-Identifier: Apache-2.0
use rustic_kernel::memory::{FrameAllocator, FrameError, PAGE_SIZE};

const GIB: u64 = 1 << 30;
const MIB: u64 = 1 << 20;

#[test]
fn frame_allocator_handles_32_gib_physical_map_with_pcie_mmio_hole() {
    // 32 GiB of usable RAM split across a 1 GiB PCIe MMIO hole:
    //   0 .. 3 GiB (usable)
    //   3 .. 4 GiB (PCIe MMIO hole, non-usable)
    //   4 .. 33 GiB (usable)
    let entries = [
        (0u64, 3 * GIB, true),
        (3 * GIB, GIB, false),
        (4 * GIB, 29 * GIB, true),
    ];
    let max_usable_end = 33 * GIB;
    let words = max_usable_end.div_ceil(PAGE_SIZE * 64) as usize;
    let bitmap_bytes = ((words as u64) * 16).next_multiple_of(PAGE_SIZE);

    let kernel_phys = 2 * MIB;
    let kernel_len = 4 * MIB;
    let bitmap_phys = FrameAllocator::find_usable_region(
        entries.iter().copied(),
        MIB,
        bitmap_bytes,
        kernel_phys,
        kernel_len,
    )
    .expect("bitmap region fits above 1 MiB and disjoint from kernel image");
    assert!(bitmap_phys >= MIB);
    assert!(bitmap_phys.is_multiple_of(PAGE_SIZE));
    assert!(
        bitmap_phys + bitmap_bytes <= kernel_phys || bitmap_phys >= kernel_phys + kernel_len,
        "bitmap must not overlap kernel image"
    );

    let mut managed = vec![0u64; words];
    let mut allocated = vec![0u64; words];
    let mut frames = FrameAllocator::new(&mut managed, &mut allocated).unwrap();
    frames.import(entries.iter().copied()).unwrap();
    assert_eq!(frames.address_limit(), 33 * GIB);
    assert_eq!(frames.total_count(), ((32 * GIB) / PAGE_SIZE) as usize);

    frames.reserve(0, MIB).unwrap();
    frames.reserve(bitmap_phys, bitmap_bytes).unwrap();
    frames.reserve(kernel_phys, kernel_len).unwrap();

    let expected_reserved = (MIB + bitmap_bytes + kernel_len) / PAGE_SIZE;
    let expected_managed = ((32 * GIB) / PAGE_SIZE - expected_reserved) as usize;
    assert_eq!(frames.total_count(), expected_managed);
    assert_eq!(frames.free_count(), expected_managed);

    // PCIe MMIO hole frames must never be managed or releasable.
    assert_eq!(frames.release(3 * GIB), Err(FrameError::NotManaged));
    assert_eq!(
        frames.release(4 * GIB - PAGE_SIZE),
        Err(FrameError::NotManaged)
    );
    assert_eq!(frames.release(33 * GIB), Err(FrameError::AddressLimit));

    // Allocate and release frames below the MMIO hole (< 3 GiB).
    let low_a = frames.allocate().unwrap();
    let low_b = frames.allocate().unwrap();
    assert!((MIB..3 * GIB).contains(&low_a));
    assert!((MIB..3 * GIB).contains(&low_b));
    assert_ne!(low_a, low_b);
    frames.release(low_a).unwrap();
    frames.release(low_b).unwrap();
    assert_eq!(frames.free_count(), expected_managed);

    // Reserve all low RAM below the MMIO hole plus 4..16 GiB so allocations must
    // come strictly from above the old 16 GiB ceiling (up through 33 GiB).
    frames.reserve(0, 3 * GIB).unwrap();
    frames.reserve(4 * GIB, 12 * GIB).unwrap();
    let remaining_above_16g = ((17 * GIB) / PAGE_SIZE) as usize;
    assert_eq!(frames.total_count(), remaining_above_16g);
    assert_eq!(frames.free_count(), remaining_above_16g);

    let high_a = frames.allocate().unwrap();
    let high_b = frames.allocate().unwrap();
    assert_eq!(high_a, 16 * GIB);
    assert_eq!(high_b, 16 * GIB + PAGE_SIZE);
    let contig = frames.allocate_contiguous_bounded(16, 128).unwrap();
    assert_eq!(contig, 16 * GIB + 2 * PAGE_SIZE);
    for page in 0..16u64 {
        assert!(frames.is_allocated(contig + page * PAGE_SIZE));
        frames.release(contig + page * PAGE_SIZE).unwrap();
    }
    frames.release(high_a).unwrap();
    frames.release(high_b).unwrap();
    assert_eq!(frames.free_count(), remaining_above_16g);

    // Reserve everything except the very last 4 frames before 33 GiB and verify
    // the allocator cleanly hands out and reclaims the top physical pages.
    let tail_start = 33 * GIB - 4 * PAGE_SIZE;
    frames.reserve(16 * GIB, tail_start - 16 * GIB).unwrap();
    assert_eq!(frames.total_count(), 4);
    let mut top_frames = Vec::new();
    while let Ok(frame) = frames.allocate() {
        top_frames.push(frame);
    }
    assert_eq!(
        top_frames,
        vec![
            tail_start,
            tail_start + PAGE_SIZE,
            tail_start + 2 * PAGE_SIZE,
            tail_start + 3 * PAGE_SIZE,
        ]
    );
    assert_eq!(frames.allocate(), Err(FrameError::Exhausted));
    for frame in top_frames {
        frames.release(frame).unwrap();
    }
    assert_eq!(frames.free_count(), 4);
}

#[test]
fn find_usable_region_respects_floor_alignment_and_kernel_exclusion() {
    // Kernel image sits at 2..4 MiB inside a 0..16 MiB usable region.
    let map = [(0u64, 16 * MIB, true)];
    // 512 KiB fits in the disjoint prefix [1 MiB, 2 MiB).
    assert_eq!(
        FrameAllocator::find_usable_region(map.iter().copied(), MIB, 512 * 1024, 2 * MIB, 2 * MIB),
        Some(MIB)
    );
    // 2 MiB does not fit in [1 MiB, 2 MiB), so it must advance past 4 MiB.
    assert_eq!(
        FrameAllocator::find_usable_region(map.iter().copied(), MIB, 2 * MIB, 2 * MIB, 2 * MIB),
        Some(4 * MIB)
    );
    // Unaligned usable entry rounds inward to whole pages.
    let unaligned = [(MIB + 123, 3 * PAGE_SIZE, true)];
    assert_eq!(
        FrameAllocator::find_usable_region(unaligned.iter().copied(), MIB, 2 * PAGE_SIZE, 0, 0),
        Some(MIB + PAGE_SIZE)
    );
    // Request larger than remaining suffix returns None.
    assert_eq!(
        FrameAllocator::find_usable_region(map.iter().copied(), MIB, 13 * MIB, 2 * MIB, 2 * MIB),
        None
    );
}
