// SPDX-License-Identifier: Apache-2.0
use rustic_abi::{hw, thread, time};

#[test]
fn time_and_futex_syscalls_occupy_44_to_47_without_colliding() {
    let numbers = [
        hw::FB_MAP,
        time::MONOTONIC_NS,
        time::WALL_NS,
        thread::FUTEX_WAIT,
        thread::FUTEX_WAKE,
    ];
    assert_eq!(numbers, [43, 44, 45, 46, 47]);
}

#[test]
fn futex_address_validator_enforces_alignment_and_canonical_user_bounds() {
    assert!(!thread::valid_futex_addr(0));
    assert!(!thread::valid_futex_addr(4092));
    assert!(!thread::valid_futex_addr(4097));
    assert!(!thread::valid_futex_addr(4098));
    assert!(thread::valid_futex_addr(4096));
    assert!(thread::valid_futex_addr(0x0000_7fff_ffff_fffc));
    assert!(!thread::valid_futex_addr(1u64 << 47));
    assert!(!thread::valid_futex_addr(0xffff_8000_0000_0000));
    assert!(!thread::valid_futex_addr(u64::MAX - 2));
}
