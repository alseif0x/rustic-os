// SPDX-License-Identifier: Apache-2.0
use rustic_abi::{block, hw, ipc, memory::*, process, runtime, thread, time, vm, vmo};

#[test]
fn heap_numbers_extend_the_used_range_without_colliding() {
    assert_eq!([MAP, UNMAP, QUERY], [21, 22, 23]);
    assert_eq!(PROTECT, 58);
    let used = [
        process::QUERY,
        process::EXIT,
        process::REPORT,
        process::GET_PID,
        ipc::SEND,
        ipc::RECEIVE,
        ipc::WAIT,
        ipc::CLOSE,
        ipc::INFO,
        block::INFO,
        block::SUBMIT,
        block::RESULT,
        block::WAIT,
        block::CANCEL,
        block::CLOSE,
        runtime::CLOCK,
        runtime::CONSOLE_WRITE,
        runtime::CONSOLE_READ,
        runtime::CONSOLE_WAIT,
        runtime::WAIT_SET,
        runtime::CONTROL,
    ];
    for number in used {
        assert!(!(MAP..=QUERY).contains(&number), "reused number {number}");
    }
    // 21 is the first free number; the control opcode 10 is a different namespace.
    assert_eq!(used.iter().copied().max(), Some(MAP - 1));
    // `PROTECT (58)` is strictly disjoint from all syscalls `0..=57`.
    let all_prior = [
        vmo::CREATE,
        vmo::MAP,
        vmo::UNMAP,
        vmo::SHARE,
        vmo::CLOSE,
        vmo::INFO,
        thread::SPAWN,
        thread::EXIT,
        thread::JOIN,
        thread::ID,
        thread::YIELD,
        thread::SET_FS,
        thread::FUTEX_WAIT,
        thread::FUTEX_WAKE,
        hw::PCI_FIND,
        hw::PCI_INFO,
        hw::PCI_ENABLE,
        hw::MMIO_MAP,
        hw::DMA_ALLOC,
        hw::DEVICE_RELEASE,
        hw::FB_INFO,
        hw::FB_MAP,
        hw::IRQ_BIND,
        hw::IRQ_ACK,
        hw::PORT_IN8,
        hw::PORT_OUT8,
        time::MONOTONIC_NS,
        time::WALL_NS,
        vm::VM_CAPS,
        vm::VM_CREATE,
        vm::VM_MAP_EPT,
        vm::VM_RUN,
        vm::VM_DESTROY,
        vm::VM_ATTACH_PCI,
    ];
    for number in used.into_iter().chain([MAP, UNMAP, QUERY]).chain(all_prior) {
        assert_ne!(PROTECT, number, "PROTECT collided with syscall {number}");
        assert!(number < PROTECT, "expected {number} < PROTECT ({PROTECT})");
    }
    assert!(!(0..=57).contains(&PROTECT));
    assert_eq!(VERSION, 1);
}

#[test]
fn only_documented_flags_and_selectors_are_accepted() {
    assert!(flags_valid(READ));
    assert!(flags_valid(WRITE));
    assert!(!flags_valid(EXEC));
    assert!(!flags_valid(WRITE | EXEC));
    assert_eq!(READ, 0);
    assert_eq!(WRITE, 1);
    assert_eq!(EXEC, 2);
    for bit in 1..64 {
        assert!(!flags_valid(1 << bit), "accepted flag bit {bit}");
        assert!(!flags_valid(WRITE | (1 << bit)), "accepted flag bit {bit}");
    }
    assert!(protect_flags_valid(READ));
    assert!(protect_flags_valid(WRITE));
    assert!(protect_flags_valid(EXEC));
    assert!(!protect_flags_valid(WRITE | EXEC));
    for bit in 2..64 {
        assert!(
            !protect_flags_valid(1 << bit),
            "protect accepted flag bit {bit}"
        );
        assert!(
            !protect_flags_valid(WRITE | (1 << bit)),
            "protect accepted WRITE | bit {bit}"
        );
        assert!(
            !protect_flags_valid(EXEC | (1 << bit)),
            "protect accepted EXEC | bit {bit}"
        );
        assert!(
            !protect_flags_valid(WRITE | EXEC | (1 << bit)),
            "protect accepted WRITE | EXEC | bit {bit}"
        );
    }
    assert!(!protect_flags_valid(u64::MAX));
    for selector in [MAPPED_PAGES, PAGE_LIMIT, WINDOW_BASE, WINDOW_PAGES] {
        assert!(selector_valid(selector));
    }
    for selector in [4, 5, 64, u64::MAX] {
        assert!(!selector_valid(selector), "accepted selector {selector}");
    }
    assert_eq!(
        [MAPPED_PAGES, PAGE_LIMIT, WINDOW_BASE, WINDOW_PAGES],
        [0, 1, 2, 3]
    );
}

#[test]
fn heap_failures_reuse_the_native_error_encoding() {
    for error in [
        runtime::Error::Size,
        runtime::Error::Address,
        runtime::Error::Invalid,
        runtime::Error::Full,
    ] {
        assert_eq!(runtime::Error::decode(error.code()), Err(error));
        // A base address is never confused with an error code.
        assert!(error.code() > u64::MAX - 4096);
    }
    assert_eq!(runtime::Error::decode(0x1000_0000), Ok(0x1000_0000));
}
