// SPDX-License-Identifier: Apache-2.0
use rustic_abi::{block, ipc, memory, process, runtime, thread::*, vmo};

#[test]
fn thread_numbers_are_contiguous_and_disjoint_from_all_other_syscalls() {
    assert_eq!(
        [SPAWN, EXIT, JOIN, ID, YIELD, SET_FS],
        [30, 31, 32, 33, 34, 35]
    );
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
        memory::MAP,
        memory::UNMAP,
        memory::QUERY,
        vmo::CREATE,
        vmo::MAP,
        vmo::UNMAP,
        vmo::SHARE,
        vmo::CLOSE,
        vmo::INFO,
    ];
    for number in used {
        assert!(
            !(SPAWN..=SET_FS).contains(&number),
            "reused number {number}"
        );
    }
    assert_eq!(used.iter().copied().max(), Some(SPAWN - 1));
    assert_eq!(VERSION, 1);
    assert_eq!(MAX_THREADS_PER_PROCESS, 32);
    assert_eq!(THREAD_STACK_PAGES, 16);
    assert_eq!(MAIN_TID, 1);
}

#[test]
fn thread_errors_reuse_runtime_error_encoding_without_colliding_with_tids() {
    for error in [
        Error::Denied,
        Error::Address,
        Error::Size,
        Error::Invalid,
        Error::Busy,
        Error::NotFound,
        Error::Full,
        Error::WouldBlock,
        Error::Closed,
        Error::Protocol,
    ] {
        assert_eq!(Error::decode(error.code()), Err(error));
        assert!(error.code() > u64::MAX - 4096);
    }
    for tid in [MAIN_TID, 2, 32, 10_000] {
        assert_eq!(Error::decode(tid), Ok(tid));
    }
}

#[test]
fn canonical_user_address_validators_reject_null_page_non_canonical_and_kernel() {
    assert!(valid_fs_base(0));
    assert!(!valid_entry(0));
    for bad in [
        1,
        4095,
        1u64 << 47,
        (1u64 << 47) + 4096,
        0xffff_8000_0000_0000,
        u64::MAX,
    ] {
        assert!(!valid_fs_base(bad), "fs_base accepted {bad:#x}");
        assert!(!valid_entry(bad), "entry accepted {bad:#x}");
    }
    for good in [4096, 0x40_0000, 0x7000_0000, (1u64 << 47) - 1] {
        assert!(valid_fs_base(good), "fs_base rejected {good:#x}");
        assert!(valid_entry(good), "entry rejected {good:#x}");
    }
}
