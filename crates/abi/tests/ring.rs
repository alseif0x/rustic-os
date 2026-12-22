// SPDX-License-Identifier: Apache-2.0
use rustic_abi::ring::*;
use rustic_abi::vmo::MAX_PAGES;

#[test]
fn header_layout_is_cache_line_separated_and_within_page_zero() {
    assert_eq!(MAGIC, u64::from_be_bytes(*b"RUSTRING"));
    assert_eq!(HEADER_SIZE, 4096);
    assert_eq!(
        [HEAD_OFFSET, TAIL_OFFSET, CAPACITY_OFFSET, MAGIC_OFFSET],
        [0, 64, 128, 192]
    );
    let offsets = [HEAD_OFFSET, TAIL_OFFSET, CAPACITY_OFFSET, MAGIC_OFFSET];
    for &offset in &offsets {
        assert!(offset.is_multiple_of(64));
        assert!(offset + 8 <= HEADER_SIZE);
    }
    for pair in offsets.windows(2) {
        assert!(pair[1] - pair[0] >= 64);
    }
}

#[test]
fn capacity_validation_rejects_short_misaligned_and_oversized_regions() {
    assert_eq!(payload_capacity(0), None);
    assert_eq!(payload_capacity(4096), None);
    assert_eq!(payload_capacity(4096 + 1), None);
    assert_eq!(payload_capacity(8192 + 64), None);
    assert_eq!(payload_capacity(8192), Some(4096));
    assert_eq!(payload_capacity(4 * 4096), Some(3 * 4096));
    assert_eq!(
        payload_capacity(MAX_PAGES as usize * 4096),
        Some((MAX_PAGES as usize - 1) * 4096)
    );
    assert_eq!(payload_capacity((MAX_PAGES as usize + 1) * 4096), None);

    assert_eq!(pages_capacity(0), None);
    assert_eq!(pages_capacity(1), None);
    assert_eq!(pages_capacity(2), Some(4096));
    assert_eq!(pages_capacity(4), Some(12_288));
    assert_eq!(
        pages_capacity(MAX_PAGES),
        Some((MAX_PAGES as usize - 1) * 4096)
    );
    assert_eq!(pages_capacity(MAX_PAGES + 1), None);
}

#[test]
fn available_counts_cover_empty_partial_full_and_corrupt_counters() {
    let cap = 12_288; // 4-page VMO (non-power-of-two payload capacity)
    assert_eq!(available_read(0, 0, cap), 0);
    assert_eq!(available_write(0, 0, cap), cap);

    assert_eq!(available_read(5000, 1200, cap), 3800);
    assert_eq!(available_write(5000, 1200, cap), cap - 3800);

    // Full ring at arbitrary high monotonic counters.
    let tail = 100_000;
    let head = tail + cap as u64;
    assert_eq!(available_read(head, tail, cap), cap);
    assert_eq!(available_write(head, tail, cap), 0);

    // Corrupt peer states fail closed to zero instead of underflowing.
    assert_eq!(available_read(10, 20, cap), 0);
    assert_eq!(available_write(10, 20, cap), 0);
    assert_eq!(available_read(cap as u64 + 1, 0, cap), 0);
    assert_eq!(available_write(cap as u64 + 1, 0, cap), 0);
    assert_eq!(available_read(0, 0, 0), 0);
    assert_eq!(available_write(0, 0, 0), 0);
}

#[test]
fn ring_slices_split_wrapping_transfers_without_overlap_or_oob() {
    let cap = 12_288;
    assert_eq!(ring_slices(0, 0, cap), ((0, 0), (0, 0)));
    assert_eq!(ring_slices(0, 100, 0), ((0, 0), (0, 0)));

    // Straight contiguous region.
    assert_eq!(ring_slices(0, 4096, cap), ((0, 4096), (0, 0)));
    assert_eq!(ring_slices(4096, 8192, cap), ((4096, 8192), (0, 0)));

    // Wrap across end of non-power-of-two payload.
    assert_eq!(ring_slices(10_000, 4096, cap), ((10_000, 2288), (0, 1808)));

    // Exact boundary wrap (monotonic cursor > capacity).
    assert_eq!(ring_slices(12_288, 12_288, cap), ((0, 12_288), (0, 0)));

    // Full-capacity wrap starting mid-buffer.
    assert_eq!(ring_slices(5000, cap, cap), ((5000, 7288), (0, 5000)));
    // Request larger than capacity clamps safely to capacity.
    assert_eq!(ring_slices(5000, cap + 500, cap), ((5000, 7288), (0, 5000)));

    // Simulate streaming 64 KiB through a 12 KiB ring using pure slice math.
    let mut backing = vec![0u8; cap];
    let mut head = 0u64;
    let mut tail = 0u64;
    let total = 65_536usize;
    let src: Vec<u8> = (0..total).map(|i| ((i * 31 + 17) & 0xff) as u8).collect();
    let mut dst = Vec::with_capacity(total);
    let mut pos = 0;

    while dst.len() < total {
        let free = available_write(head, tail, cap);
        let to_write = free.min(total - pos).min(1777);
        if to_write > 0 {
            let ((o1, l1), (o2, l2)) = ring_slices(head, to_write, cap);
            backing[o1..o1 + l1].copy_from_slice(&src[pos..pos + l1]);
            if l2 > 0 {
                backing[o2..o2 + l2].copy_from_slice(&src[pos + l1..pos + l1 + l2]);
            }
            head += to_write as u64;
            pos += to_write;
        }
        let avail = available_read(head, tail, cap);
        let to_read = avail.min(1111);
        if to_read > 0 {
            let ((o1, l1), (o2, l2)) = ring_slices(tail, to_read, cap);
            dst.extend_from_slice(&backing[o1..o1 + l1]);
            if l2 > 0 {
                dst.extend_from_slice(&backing[o2..o2 + l2]);
            }
            tail += to_read as u64;
        }
    }
    assert_eq!(dst, src);
    assert_eq!(head, total as u64);
    assert_eq!(tail, total as u64);
    assert_eq!(available_read(head, tail, cap), 0);
    assert_eq!(available_write(head, tail, cap), cap);
}
