// SPDX-License-Identifier: Apache-2.0
use rustic_abi::vmo::{MAX_PAGES, RIGHT_ALL, RIGHT_MAP, RIGHT_READ, RIGHT_TRANSFER, RIGHT_WRITE};
use rustic_kernel::memory::{
    PAGE_SIZE,
    vmo::{HANDLES_PER_OWNER, MAX_MAPPINGS_PER_OWNER, VmoError, VmoTable, WINDOW_BASE, WINDOW_END},
};

fn fake_frames(start: u64, count: u64) -> Vec<u64> {
    (0..count).map(|i| start + i * PAGE_SIZE).collect()
}

#[test]
fn create_info_and_close_return_exact_frames_and_reject_invalid_sizes() {
    let mut table = VmoTable::new();
    assert_eq!(table.live_counts(), (0, 0, 0));

    assert_eq!(table.create(1, Vec::new()), Err(VmoError::Size));
    assert_eq!(
        table.create(1, fake_frames(0x10_0000, MAX_PAGES + 1)),
        Err(VmoError::Size)
    );
    assert_eq!(table.live_counts(), (0, 0, 0));

    let frames = fake_frames(0x20_0000, 4);
    let handle = table.create(1, frames.clone()).unwrap();
    assert_eq!(handle >> 56, 2, "VMO handles occupy domain 2");
    assert_eq!(table.live_counts(), (1, 1, 0));
    assert_eq!(table.info(1, handle), Ok(4));
    assert_eq!(table.info(2, handle), Err(VmoError::Handle));
    assert_eq!(table.close(2, handle), Err(VmoError::Handle));

    assert_eq!(table.close(1, handle), Ok(Some(frames)));
    assert_eq!(table.live_counts(), (0, 0, 0));
    assert_eq!(table.info(1, handle), Err(VmoError::Handle));
    assert_eq!(table.close(1, handle), Err(VmoError::Handle));
}

#[test]
fn share_enforces_transfer_right_and_attenuates_rights_without_escalation() {
    let mut table = VmoTable::new();
    let frames = fake_frames(0x30_0000, 2);
    let h1 = table.create(1, frames.clone()).unwrap();

    // Zero or unknown rights bits are rejected.
    assert_eq!(table.share(1, h1, 2, 0), Err(VmoError::Denied));
    assert_eq!(table.share(1, h1, 2, 0x10), Err(VmoError::Denied));
    assert_eq!(table.share(1, h1, 2, 0xff), Err(VmoError::Denied));
    // Foreign owner cannot share.
    assert_eq!(table.share(2, h1, 3, RIGHT_READ), Err(VmoError::Handle));

    // Share read+map+transfer (no write) to owner 2.
    let h2 = table
        .share(1, h1, 2, RIGHT_READ | RIGHT_MAP | RIGHT_TRANSFER)
        .unwrap();
    assert_ne!(h1, h2);
    assert_eq!(table.live_counts(), (1, 2, 0));

    // Owner 2 cannot map writable or re-share with write right.
    assert_eq!(table.prepare_map(2, h2, None, true), Err(VmoError::Denied));
    assert_eq!(
        table.share(2, h2, 3, RIGHT_READ | RIGHT_WRITE | RIGHT_MAP),
        Err(VmoError::Denied)
    );

    // Owner 2 can re-share a strictly weaker subset without transfer to owner 3.
    let h3 = table.share(2, h2, 3, RIGHT_READ | RIGHT_MAP).unwrap();
    assert_eq!(table.live_counts(), (1, 3, 0));
    // Owner 3 lacks RIGHT_TRANSFER so cannot re-share at all.
    assert_eq!(table.share(3, h3, 4, RIGHT_READ), Err(VmoError::Denied));

    // Share read-only (no RIGHT_MAP) to owner 4: info works, map is denied.
    let h4 = table.share(1, h1, 4, RIGHT_READ).unwrap();
    assert_eq!(table.info(4, h4), Ok(2));
    assert_eq!(table.prepare_map(4, h4, None, false), Err(VmoError::Denied));

    // Frames are only released when the very last handle is closed.
    assert_eq!(table.close(1, h1), Ok(None));
    assert_eq!(table.close(2, h2), Ok(None));
    assert_eq!(table.close(3, h3), Ok(None));
    assert_eq!(table.close(4, h4), Ok(Some(frames)));
    assert_eq!(table.live_counts(), (0, 0, 0));
}

#[test]
fn dual_owner_map_unmap_hints_and_gap_reuse_prevent_overlaps() {
    let mut table = VmoTable::new();
    let frames_a = fake_frames(0x40_0000, 3);
    let frames_b = fake_frames(0x50_0000, 2);
    let ha = table.create(1, frames_a.clone()).unwrap();
    let hb = table.create(1, frames_b.clone()).unwrap();
    let peer_a = table
        .share(1, ha, 2, RIGHT_READ | RIGHT_WRITE | RIGHT_MAP)
        .unwrap();

    // Auto-placement starts at WINDOW_BASE and packs without overlap.
    let (va1, f1) = table.prepare_map(1, ha, None, true).unwrap();
    assert_eq!(va1, WINDOW_BASE);
    assert_eq!(f1, frames_a.as_slice());
    assert_eq!(table.mapping_writable(1, va1), Some(true));

    let (va2, f2) = table.prepare_map(1, hb, None, false).unwrap();
    assert_eq!(va2, WINDOW_BASE + 3 * PAGE_SIZE);
    assert_eq!(f2, frames_b.as_slice());
    assert_eq!(table.mapping_writable(1, va2), Some(false));

    // Distinct owner gets its own independent VA window starting at WINDOW_BASE.
    let (peer_va, peer_f) = table.prepare_map(2, peer_a, None, true).unwrap();
    assert_eq!(peer_va, WINDOW_BASE);
    assert_eq!(peer_f, frames_a.as_slice());

    // Hint validation: misaligned, below window, past window, and overlapping fail.
    assert_eq!(
        table.prepare_map(1, ha, Some(WINDOW_BASE + 1), false),
        Err(VmoError::Address)
    );
    assert_eq!(
        table.prepare_map(1, ha, Some(WINDOW_BASE - PAGE_SIZE), false),
        Err(VmoError::Address)
    );
    assert_eq!(
        table.prepare_map(1, ha, Some(WINDOW_END - 2 * PAGE_SIZE), false),
        Err(VmoError::Address)
    );
    assert_eq!(
        table.prepare_map(1, ha, Some(WINDOW_BASE + 2 * PAGE_SIZE), false),
        Err(VmoError::Address)
    );

    // Valid explicit hint succeeds.
    let explicit = WINDOW_BASE + 16 * PAGE_SIZE;
    let (va3, _) = table.prepare_map(1, ha, Some(explicit), false).unwrap();
    assert_eq!(va3, explicit);
    assert_eq!(table.live_counts(), (2, 3, 4));

    // Unmapping first mapping opens a 3-page gap at WINDOW_BASE that a 2-page auto map reuses.
    assert_eq!(table.unmap(1, va1), Ok((va1, 3, None)));
    assert_eq!(table.mapping_writable(1, va1), None);
    let (reused, _) = table.prepare_map(1, hb, None, true).unwrap();
    assert_eq!(reused, WINDOW_BASE);

    // Foreign unmap is rejected.
    assert_eq!(table.unmap(2, va2), Err(VmoError::NotMapped));

    // Clean up everything and verify exact frame reclamation.
    assert_eq!(table.unmap(1, reused), Ok((reused, 2, None)));
    assert_eq!(table.unmap(1, va2), Ok((va2, 2, None)));
    assert_eq!(table.unmap(1, va3), Ok((va3, 3, None)));
    assert_eq!(table.unmap(2, peer_va), Ok((peer_va, 3, None)));
    assert_eq!(table.close(1, ha), Ok(None));
    assert_eq!(table.close(2, peer_a), Ok(Some(frames_a)));
    assert_eq!(table.close(1, hb), Ok(Some(frames_b)));
    assert_eq!(table.live_counts(), (0, 0, 0));
}

#[test]
fn crash_close_owner_keeps_shared_frames_alive_until_peer_closes_and_unmaps() {
    let mut table = VmoTable::new();
    let shared_frames = fake_frames(0x60_0000, 4);
    let private_frames = fake_frames(0x70_0000, 2);

    let h_shared_1 = table.create(1, shared_frames.clone()).unwrap();
    let h_private_1 = table.create(1, private_frames.clone()).unwrap();
    let h_shared_2 = table
        .share(1, h_shared_1, 2, RIGHT_READ | RIGHT_WRITE | RIGHT_MAP)
        .unwrap();

    // Both owners map the shared VMO; owner 1 also maps its private VMO twice
    // and closes its private handle before crashing.
    let (va_s1, _) = table.prepare_map(1, h_shared_1, None, true).unwrap();
    let (va_p1a, _) = table.prepare_map(1, h_private_1, None, true).unwrap();
    let (va_p1b, _) = table.prepare_map(1, h_private_1, None, false).unwrap();
    assert_eq!(table.close(1, h_private_1), Ok(None));

    let (va_s2, _) = table.prepare_map(2, h_shared_2, None, true).unwrap();
    // Peer 2 closes its handle while keeping its live mapping!
    assert_eq!(table.close(2, h_shared_2), Ok(None));
    assert_eq!(table.live_counts(), (2, 1, 4));

    // Owner 1 crashes: all 3 of owner 1's mappings must be returned for unmapping,
    // private_frames must be freed ONCE, and shared_frames must stay alive for peer 2!
    let (mut ranges_1, freed_1) = table.close_owner(1);
    ranges_1.sort_unstable();
    let mut expected_ranges = vec![(va_s1, 4), (va_p1a, 2), (va_p1b, 2)];
    expected_ranges.sort_unstable();
    assert_eq!(ranges_1, expected_ranges);
    assert_eq!(freed_1, vec![private_frames]);
    assert_eq!(table.live_counts(), (1, 0, 1));

    // Peer 2 still holds its mapping; unmapping it finally releases shared_frames!
    assert_eq!(table.unmap(2, va_s2), Ok((va_s2, 4, Some(shared_frames))));
    assert_eq!(table.live_counts(), (0, 0, 0));
}

#[test]
fn rollback_map_restores_va_and_refcounts() {
    let mut table = VmoTable::new();
    let frames = fake_frames(0x80_0000, 4);
    let h = table.create(1, frames.clone()).unwrap();

    let (va, _) = table.prepare_map(1, h, None, true).unwrap();
    assert_eq!(va, WINDOW_BASE);
    assert_eq!(table.live_counts(), (1, 1, 1));

    table.rollback_map(1, va);
    assert_eq!(table.live_counts(), (1, 1, 0));
    assert_eq!(table.mapping_writable(1, va), None);

    // Same VA is immediately reusable and closing the handle frees the frames.
    let (va2, _) = table.prepare_map(1, h, None, true).unwrap();
    assert_eq!(va2, WINDOW_BASE);
    table.rollback_map(1, va2);
    assert_eq!(table.close(1, h), Ok(Some(frames)));
    assert_eq!(table.live_counts(), (0, 0, 0));
}

#[test]
fn per_owner_handle_and_mapping_quotas_are_enforced_without_leaks() {
    let mut table = VmoTable::new();
    let mut handles = Vec::new();
    for i in 0..HANDLES_PER_OWNER {
        let frames = fake_frames(0x100_0000 + i as u64 * PAGE_SIZE, 1);
        handles.push(table.create(1, frames).unwrap());
    }
    // 65th handle for owner 1 must fail cleanly and return frames via create_or_return.
    let extra = fake_frames(0x900_0000, 1);
    assert_eq!(table.can_create(1, 1), Err(VmoError::Full));
    assert_eq!(
        table.create_or_return(1, extra.clone()),
        Err((VmoError::Full, extra))
    );

    // Mapping quota per owner.
    let first = handles[0];
    let mut bases = Vec::new();
    for _ in 0..MAX_MAPPINGS_PER_OWNER {
        let (va, _) = table.prepare_map(1, first, None, false).unwrap();
        bases.push(va);
    }
    bases.sort_unstable();
    bases.dedup();
    assert_eq!(bases.len(), MAX_MAPPINGS_PER_OWNER);
    assert_eq!(
        table.prepare_map(1, first, None, false),
        Err(VmoError::Full)
    );

    let (ranges, freed) = table.close_owner(1);
    assert_eq!(ranges.len(), MAX_MAPPINGS_PER_OWNER);
    assert_eq!(freed.len(), HANDLES_PER_OWNER);
    assert_eq!(table.live_counts(), (0, 0, 0));
    assert_eq!(table.can_create(1, 1), Ok(()));
    assert_eq!(table.share(1, first, 2, RIGHT_ALL), Err(VmoError::Handle));
}
