// SPDX-License-Identifier: Apache-2.0
use rustic_abi::{block, ipc, memory, process, runtime, vmo::*};

#[test]
fn vmo_numbers_occupy_24_to_29_without_colliding() {
    assert_eq!(
        [CREATE, MAP, UNMAP, SHARE, CLOSE, INFO],
        [24, 25, 26, 27, 28, 29]
    );
    let existing = [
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
        memory::MAP,
        memory::UNMAP,
        memory::QUERY,
    ];
    for number in existing {
        assert!(!(CREATE..=INFO).contains(&number), "reused number {number}");
    }
    for number in 30..=35 {
        assert!(
            !(CREATE..=INFO).contains(&number),
            "overlapped thread number {number}"
        );
    }
    assert_eq!(VERSION, 1);
}

#[test]
fn rights_flags_and_page_bounds_validate_strictly() {
    assert_eq!(RIGHT_READ, 1);
    assert_eq!(RIGHT_WRITE, 2);
    assert_eq!(RIGHT_MAP, 4);
    assert_eq!(RIGHT_TRANSFER, 8);
    assert_eq!(RIGHT_ALL, 0x0f);
    assert_eq!(MAX_PAGES, 1024);
    assert_eq!(MAP_READ, 0);
    assert_eq!(MAP_WRITE, 1);

    assert!(!pages_valid(0));
    assert!(pages_valid(1));
    assert!(pages_valid(MAX_PAGES));
    assert!(!pages_valid(MAX_PAGES + 1));
    assert!(!pages_valid(u64::MAX));

    assert!(map_flags_valid(MAP_READ));
    assert!(map_flags_valid(MAP_WRITE));
    for bit in 1..64 {
        assert!(!map_flags_valid(1 << bit), "accepted flag bit {bit}");
        assert!(!map_flags_valid(MAP_WRITE | (1 << bit)));
    }

    assert!(!rights_valid(0));
    for mask in 1..=u64::from(RIGHT_ALL) {
        assert!(rights_valid(mask));
    }
    for bit in 4..64 {
        assert!(!rights_valid(1 << bit), "accepted right bit {bit}");
        assert!(!rights_valid(u64::from(RIGHT_ALL) | (1 << bit)));
    }
}

#[test]
fn vmo_errors_reuse_runtime_encoding_disjoint_from_handles_and_addresses() {
    for error in [
        Error::Denied,
        Error::Address,
        Error::Size,
        Error::Invalid,
        Error::NotFound,
        Error::Full,
        Error::Closed,
        Error::Protocol,
    ] {
        assert_eq!(Error::decode(error.code()), Err(error));
        assert!(error.code() > u64::MAX - 4096);
    }
    // Domain-2 VMO handles and VMO window addresses decode as success values.
    let sample_handle = (2u64 << 56) | 1;
    assert_eq!(Error::decode(sample_handle), Ok(sample_handle));
    assert_eq!(Error::decode(0x2000_0000), Ok(0x2000_0000));
}
