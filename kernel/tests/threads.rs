// SPDX-License-Identifier: Apache-2.0
use rustic_kernel::{
    ipc::{Broker, READ, WRITE},
    memory::PAGE_SIZE,
    process::{
        elf::STACK_GUARD,
        heap,
        threads::{
            Error, GUARD_PAGES, MAX_WORKER_THREADS, SLOT_PAGES, SLOT_STRIDE, STACK_PAGES,
            StackPool, WINDOW_BASE, WINDOW_END, canonical_user, valid_entry,
        },
    },
};

#[test]
fn slot_geometry_has_guard_page_and_stays_inside_disjoint_window() {
    assert_eq!(WINDOW_BASE, 0x7000_0000);
    assert_eq!(WINDOW_END, 0x7F00_0000);
    assert_eq!(STACK_PAGES, 16);
    assert_eq!(GUARD_PAGES, 1);
    assert_eq!(SLOT_PAGES, 17);
    assert_eq!(SLOT_STRIDE, 0x1_1000);
    assert_eq!(MAX_WORKER_THREADS, 31);
    const { assert!(heap::WINDOW_END <= WINDOW_BASE) };
    const { assert!(WINDOW_END <= STACK_GUARD) };

    let mut pool = StackPool::new();
    let first = pool.allocate().unwrap();
    let second = pool.allocate().unwrap();
    assert_eq!(first.index(), 0);
    assert_eq!(first.guard_page(), WINDOW_BASE);
    assert_eq!(first.stack_base(), WINDOW_BASE + PAGE_SIZE);
    assert_eq!(first.stack_top(), WINDOW_BASE + SLOT_STRIDE);
    assert_eq!(first.initial_rsp(), first.stack_top() - 8);
    assert_eq!(first.initial_rsp() % 16, 8);
    assert_eq!(first.stack_pages(), STACK_PAGES);

    assert_eq!(second.index(), 1);
    assert_eq!(second.guard_page(), first.stack_top());
    assert_eq!(second.stack_base(), first.stack_top() + PAGE_SIZE);
    assert_eq!(second.stack_top(), WINDOW_BASE + 2 * SLOT_STRIDE);
}

#[test]
fn pool_allocates_all_31_slots_refuses_full_and_reuses_after_release() {
    let mut pool = StackPool::new();
    let mut slots = Vec::new();
    for expected in 0..MAX_WORKER_THREADS {
        let slot = pool.allocate().unwrap();
        assert_eq!(slot.index(), expected);
        assert!(slot.stack_top() <= WINDOW_END);
        assert!(pool.is_allocated(slot));
        slots.push(slot);
    }
    assert_eq!(pool.active_count(), MAX_WORKER_THREADS);
    assert_eq!(pool.allocate(), Err(Error::Full));

    // Releasing middle slots makes the lowest released slot reuse first.
    let freed_a = slots[5];
    let freed_b = slots[19];
    assert_eq!(pool.release(freed_b), Ok(()));
    assert_eq!(pool.release(freed_a), Ok(()));
    assert_eq!(pool.release(freed_a), Err(Error::Invalid));
    assert!(!pool.is_allocated(freed_a));
    assert_eq!(pool.active_count(), MAX_WORKER_THREADS - 2);

    assert_eq!(pool.allocate(), Ok(freed_a));
    assert_eq!(pool.allocate(), Ok(freed_b));
    assert_eq!(pool.allocate(), Err(Error::Full));

    for slot in slots {
        assert_eq!(pool.release(slot), Ok(()));
    }
    assert_eq!(pool.active_count(), 0);
}

#[test]
fn canonical_user_and_entry_reject_null_page_non_canonical_and_kernel_addresses() {
    assert!(canonical_user(0));
    assert!(!valid_entry(0));
    for bad in [
        1,
        PAGE_SIZE - 1,
        1u64 << 47,
        (1u64 << 47) + PAGE_SIZE,
        0xffff_8000_0000_0000,
        u64::MAX,
    ] {
        assert!(!canonical_user(bad), "canonical_user accepted {bad:#x}");
        assert!(!valid_entry(bad), "valid_entry accepted {bad:#x}");
    }
    for good in [PAGE_SIZE, 0x40_0000, WINDOW_BASE, (1u64 << 47) - 1] {
        assert!(canonical_user(good), "canonical_user rejected {good:#x}");
        assert!(valid_entry(good), "valid_entry rejected {good:#x}");
    }
}

#[test]
fn broker_peer_of_tracks_connect_transfer_rights_and_close() {
    let mut broker = Broker::new();
    let (a, b) = broker.connect(10, 20).unwrap();
    assert_eq!(broker.peer_of(10, a), Some(20));
    assert_eq!(broker.peer_of(20, b), Some(10));
    assert_eq!(broker.peer_of(20, a), None);
    assert_eq!(broker.peer_of(10, 0), None);

    // Moving B's endpoint to owner 30 updates peer_of for A immediately.
    let c = broker.transfer(20, b, 30, READ | WRITE).unwrap();
    assert_eq!(broker.peer_of(10, a), Some(30));
    assert_eq!(broker.peer_of(30, c), Some(10));
    assert_eq!(broker.peer_of(20, b), None);

    // Attenuating A's handle to READ-only rejects peer_of (WRITE required).
    let a_ro = broker.transfer(10, a, 10, READ).unwrap();
    assert_eq!(broker.peer_of(10, a_ro), None);
    assert_eq!(broker.peer_of(30, c), Some(10));

    // Closing peer endpoint clears peer_of.
    broker.close(10, a_ro).unwrap();
    assert_eq!(broker.peer_of(30, c), None);
    broker.close(30, c).unwrap();
    assert_eq!(broker.counts(), (0, 0));
}
