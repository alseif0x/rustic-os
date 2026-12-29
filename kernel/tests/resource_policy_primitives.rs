// SPDX-License-Identifier: Apache-2.0
//! Host verification tests for Wave 4 / M131 Ring-0 resource policy primitives (`#280` / `#268`):
//! - `FrameAllocator` bounded emergency reserve, 4-level pressure classification, class-aware
//!   allocation gating, and reserve replenishment across repeated pressure cycles.
//! - `SchedClassPolicy` deterministic 3-class weighted scheduling with a strict `>= 5%`
//!   anti-starvation floor for `Background` workloads and unused-slot redistribution.
#![forbid(unsafe_code)]

use rustic_abi::runtime::{
    EMERGENCY_RESERVE_MAX_FRAMES, PRESSURE_CRITICAL, PRESSURE_ELEVATED, PRESSURE_EMERGENCY,
    PRESSURE_NORMAL, SCHED_CLASS_BACKGROUND, SCHED_CLASS_INTERACTIVE, SCHED_CLASS_NORMAL,
};
use rustic_kernel::{
    memory::{FrameAllocator, FrameError, PAGE_SIZE},
    process::sched_policy::{
        ANTI_STARVATION_FLOOR_PCT, SchedClass, SchedClassPolicy, WEIGHTED_CYCLE_LEN,
    },
};

fn make_allocator(total_frames: usize) -> (Vec<u64>, Vec<u64>) {
    let words = total_frames.div_ceil(64).max(1);
    (vec![0u64; words], vec![0u64; words])
}

#[test]
fn frame_allocator_emergency_reserve_scales_proportionally_and_caps_at_16_mib() {
    // Small map: 256 frames (1 MiB) -> 1/16th = 16 frames.
    let (mut m_small, mut a_small) = make_allocator(256);
    let mut small = FrameAllocator::new(&mut m_small, &mut a_small).unwrap();
    small
        .import([(0, 256 * PAGE_SIZE, true)].into_iter())
        .unwrap();
    assert_eq!(small.total_count(), 256);
    assert_eq!(small.emergency_reserve_frames(), 16);
    assert_eq!(small.pressure_level(), PRESSURE_NORMAL);
    assert!(small.reserve_replenished());

    // 256 MiB QEMU guest: 65,536 frames -> exactly capped at 4096 frames (16 MiB).
    let frames_256m = (256usize * 1024 * 1024) / PAGE_SIZE as usize;
    let (mut m_256, mut a_256) = make_allocator(frames_256m);
    let mut guest_256m = FrameAllocator::new(&mut m_256, &mut a_256).unwrap();
    guest_256m
        .import([(0, frames_256m as u64 * PAGE_SIZE, true)].into_iter())
        .unwrap();
    assert_eq!(
        guest_256m.emergency_reserve_frames(),
        EMERGENCY_RESERVE_MAX_FRAMES as usize
    );
    assert_eq!(guest_256m.pressure_level(), PRESSURE_NORMAL);
    assert!(guest_256m.reserve_replenished());

    // 512 MiB host: 131,072 frames -> remains strictly capped at 4096 frames (16 MiB).
    let frames_512m = frames_256m * 2;
    let (mut m_512, mut a_512) = make_allocator(frames_512m);
    let mut guest_512m = FrameAllocator::new(&mut m_512, &mut a_512).unwrap();
    guest_512m
        .import([(0, frames_512m as u64 * PAGE_SIZE, true)].into_iter())
        .unwrap();
    assert_eq!(
        guest_512m.emergency_reserve_frames(),
        EMERGENCY_RESERVE_MAX_FRAMES as usize
    );
}

#[test]
fn frame_allocator_pressure_levels_emergency_gate_and_repeated_replenishment() {
    // 160 usable frames -> reserve = 10 frames:
    //   free > 40  => PRESSURE_NORMAL (0)
    //   21..=40    => PRESSURE_ELEVATED (1)
    //   11..=20    => PRESSURE_CRITICAL (2)
    //   0..=10     => PRESSURE_EMERGENCY (3)
    let total = 160usize;
    let (mut managed, mut allocated) = make_allocator(total);
    let mut frames = FrameAllocator::new(&mut managed, &mut allocated).unwrap();
    frames
        .import([(0, total as u64 * PAGE_SIZE, true)].into_iter())
        .unwrap();

    let reserve = frames.emergency_reserve_frames();
    assert_eq!(reserve, 10);

    // Repeat 4 full exhaustion -> emergency use -> release -> replenishment cycles.
    for cycle in 0..4u32 {
        assert_eq!(frames.free_count(), total, "cycle {cycle} starts full");
        assert_eq!(frames.pressure_level(), PRESSURE_NORMAL);
        assert!(frames.reserve_replenished());

        let mut regular_held = Vec::new();
        let mut saw_normal = false;
        let mut saw_elevated = false;
        let mut saw_critical = false;

        while let Ok(addr) = frames.allocate_for_class(false) {
            regular_held.push(addr);
            match frames.pressure_level() {
                PRESSURE_NORMAL => saw_normal = true,
                PRESSURE_ELEVATED => saw_elevated = true,
                PRESSURE_CRITICAL => saw_critical = true,
                PRESSURE_EMERGENCY => {}
                other => panic!("unexpected pressure level {other}"),
            }
        }

        assert!(saw_normal && saw_elevated && saw_critical);
        assert_eq!(regular_held.len(), total - reserve);
        assert_eq!(frames.free_count(), reserve);
        assert_eq!(frames.pressure_level(), PRESSURE_EMERGENCY);
        assert!(!frames.reserve_replenished());
        // Non-emergency allocations must keep failing closed while at/below reserve.
        assert_eq!(frames.allocate_for_class(false), Err(FrameError::Exhausted));

        // Emergency-privileged path (input / supervisor / FS metadata / recovery) succeeds
        // using the protected reserve frames.
        let mut emergency_held = Vec::new();
        for _ in 0..reserve {
            let addr = frames
                .allocate_for_class(true)
                .expect("emergency-privileged caller may draw from reserve");
            emergency_held.push(addr);
        }
        assert_eq!(frames.free_count(), 0);
        assert_eq!(frames.pressure_level(), PRESSURE_EMERGENCY);
        assert_eq!(frames.allocate_for_class(true), Err(FrameError::Exhausted));

        // Releasing only emergency frames leaves free == reserve (still not replenished).
        for addr in emergency_held {
            frames.release(addr).unwrap();
        }
        assert_eq!(frames.free_count(), reserve);
        assert!(!frames.reserve_replenished());
        assert_eq!(frames.allocate_for_class(false), Err(FrameError::Exhausted));

        // Releasing one regular frame crosses `free > reserve`, restoring replenishment.
        let first_reclaimed = regular_held.pop().unwrap();
        frames.release(first_reclaimed).unwrap();
        assert_eq!(frames.free_count(), reserve + 1);
        assert!(frames.reserve_replenished());
        assert_eq!(frames.pressure_level(), PRESSURE_CRITICAL);

        // Release remaining frames and confirm full return to Normal.
        for addr in regular_held {
            frames.release(addr).unwrap();
        }
        assert_eq!(frames.free_count(), total);
        assert_eq!(frames.pressure_level(), PRESSURE_NORMAL);
        assert!(frames.reserve_replenished());
    }

    // Legacy `allocate()` / `release()` path remains 100% compatible all the way to 0 free.
    let mut legacy_held = Vec::new();
    while let Ok(addr) = frames.allocate() {
        legacy_held.push(addr);
    }
    assert_eq!(legacy_held.len(), total);
    assert_eq!(frames.allocate(), Err(FrameError::Exhausted));
    for addr in legacy_held {
        frames.release(addr).unwrap();
    }
    assert_eq!(frames.free_count(), total);
}

#[test]
fn sched_class_policy_enforces_weights_and_five_percent_anti_starvation_floor() {
    assert_eq!(ANTI_STARVATION_FLOOR_PCT, 5);
    assert_eq!(WEIGHTED_CYCLE_LEN, 20);
    assert_eq!(
        SchedClass::from_raw(SCHED_CLASS_INTERACTIVE),
        Some(SchedClass::Interactive)
    );
    assert_eq!(
        SchedClass::from_raw(SCHED_CLASS_NORMAL),
        Some(SchedClass::Normal)
    );
    assert_eq!(
        SchedClass::from_raw(SCHED_CLASS_BACKGROUND),
        Some(SchedClass::Background)
    );
    assert_eq!(SchedClass::from_raw(3), None);
    assert_eq!(SchedClass::from_raw(u64::MAX), None);
    assert_eq!(
        SchedClass::Interactive.cycle_slots()
            + SchedClass::Normal.cycle_slots()
            + SchedClass::Background.cycle_slots(),
        WEIGHTED_CYCLE_LEN
    );

    let mut policy = SchedClassPolicy::new();
    let mut max_bg_gap = 0usize;
    let mut bg_gap = 0usize;
    let mut max_interactive_gap = 0usize;
    let mut interactive_gap = 0usize;

    // 200 quanta (10 full cycles) under sustained 3-class contention.
    for _ in 0..200 {
        let picked = policy
            .select_next(true, true, true)
            .expect("all three classes are runnable");
        if picked == SchedClass::Background {
            max_bg_gap = max_bg_gap.max(bg_gap);
            bg_gap = 0;
        } else {
            bg_gap += 1;
        }
        if picked == SchedClass::Interactive {
            max_interactive_gap = max_interactive_gap.max(interactive_gap);
            interactive_gap = 0;
        } else {
            interactive_gap += 1;
        }
    }

    let stats = policy.stats();
    assert_eq!(stats.total_quanta, 200);
    assert_eq!(stats.interactive_quanta, 130);
    assert_eq!(stats.normal_quanta, 60);
    assert_eq!(stats.background_quanta, 10);
    assert_eq!(stats.share_pct(SchedClass::Interactive), 65);
    assert_eq!(stats.share_pct(SchedClass::Normal), 30);
    assert_eq!(stats.share_pct(SchedClass::Background), 5);
    assert!(
        stats.share_pct(SchedClass::Background) >= ANTI_STARVATION_FLOOR_PCT,
        "background must never fall below the 5% anti-starvation floor"
    );
    assert!(
        max_bg_gap < WEIGHTED_CYCLE_LEN,
        "background waited {max_bg_gap} quanta (expected < {WEIGHTED_CYCLE_LEN})"
    );
    assert!(
        max_interactive_gap <= 1,
        "interactive waited {max_interactive_gap} quanta (expected <= 1)"
    );
}

#[test]
fn sched_class_policy_redistributes_unused_slots_and_preserves_idle_cursor() {
    let mut policy = SchedClassPolicy::new();

    // Idle call returns None and does not drift the cursor.
    assert_eq!(policy.select_next(false, false, false), None);
    assert_eq!(policy.cursor(), 0);
    assert_eq!(policy.stats().total_quanta, 0);

    // Interactive + Background only: Normal's 6 slots redistribute to Interactive (19/20 = 95%),
    // while Background retains its 5% anti-starvation floor (1/20 = 5%).
    for _ in 0..200 {
        assert!(policy.select_next(true, false, true).is_some());
    }
    let stats = policy.stats();
    assert_eq!(stats.interactive_quanta, 190);
    assert_eq!(stats.normal_quanta, 0);
    assert_eq!(stats.background_quanta, 10);
    assert_eq!(stats.share_pct(SchedClass::Background), 5);

    // Normal + Background only: Interactive's 13 slots redistribute to Normal (19/20 = 95%),
    // Background retains 5%.
    policy.reset();
    for _ in 0..200 {
        assert!(policy.select_next(false, true, true).is_some());
    }
    let stats = policy.stats();
    assert_eq!(stats.interactive_quanta, 0);
    assert_eq!(stats.normal_quanta, 190);
    assert_eq!(stats.background_quanta, 10);

    // Background alone gets 100% of CPU quanta (zero wasted slots).
    policy.reset();
    for _ in 0..40 {
        assert_eq!(
            policy.select_next(false, false, true),
            Some(SchedClass::Background)
        );
    }
    assert_eq!(policy.stats().share_pct(SchedClass::Background), 100);

    // Normal alone (default legacy compatibility) gets 100% of CPU quanta.
    policy.reset();
    for _ in 0..40 {
        assert_eq!(
            policy.select_next(false, true, false),
            Some(SchedClass::Normal)
        );
    }
    assert_eq!(policy.stats().share_pct(SchedClass::Normal), 100);
}
