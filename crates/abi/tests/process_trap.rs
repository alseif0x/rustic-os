// SPDX-License-Identifier: Apache-2.0
use rustic_abi::{
    block, hw, ipc, memory,
    process::{self, SYSCALL_TRAP_FRAME_BYTES, SyscallTrapFrame},
    runtime, thread, time, vm, vmo,
};

#[test]
fn set_syscall_trap_number_is_60_and_disjoint_from_all_prior_syscalls() {
    assert_eq!(process::SET_SYSCALL_TRAP, 60);

    let mut prior = [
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
        thread::SPAWN,
        thread::EXIT,
        thread::JOIN,
        thread::ID,
        thread::YIELD,
        thread::SET_FS,
        hw::PCI_FIND,
        hw::PCI_INFO,
        hw::PCI_ENABLE,
        hw::MMIO_MAP,
        hw::DMA_ALLOC,
        hw::DEVICE_RELEASE,
        hw::FB_INFO,
        hw::FB_MAP,
        time::MONOTONIC_NS,
        time::WALL_NS,
        thread::FUTEX_WAIT,
        thread::FUTEX_WAKE,
        hw::IRQ_BIND,
        hw::IRQ_ACK,
        hw::PORT_IN8,
        hw::PORT_OUT8,
        vm::VM_CAPS,
        vm::VM_CREATE,
        vm::VM_MAP_EPT,
        vm::VM_RUN,
        vm::VM_DESTROY,
        vm::VM_ATTACH_PCI,
        memory::PROTECT,
        vm::VM_MAP_PCI_BAR,
    ];

    prior.sort_unstable();
    let expected: [u64; 60] = core::array::from_fn(|i| i as u64);
    assert_eq!(prior, expected, "prior syscalls must cover 0..=59 uniquely");
    for number in prior {
        assert_ne!(
            process::SET_SYSCALL_TRAP,
            number,
            "SET_SYSCALL_TRAP collided with syscall {number}"
        );
        assert!(number < process::SET_SYSCALL_TRAP);
    }
    assert!(!(0..=59).contains(&process::SET_SYSCALL_TRAP));

    assert_eq!(hw::KLOG_READ, 61);
    assert_eq!(hw::PCI_LIST, 62);
    assert_eq!(vm::VM_BIND_PCI_IRQ, 63);
    let mut all = [0u64; 64];
    all[..60].copy_from_slice(&prior);
    all[60] = process::SET_SYSCALL_TRAP;
    all[61] = hw::KLOG_READ;
    all[62] = hw::PCI_LIST;
    all[63] = vm::VM_BIND_PCI_IRQ;
    all.sort_unstable();
    let expected_all: [u64; 64] = core::array::from_fn(|i| i as u64);
    assert_eq!(
        all, expected_all,
        "all syscalls including SET_SYSCALL_TRAP, KLOG_READ, PCI_LIST, and VM_BIND_PCI_IRQ must cover 0..=63 uniquely"
    );
}

#[test]
fn syscall_trap_frame_is_144_bytes_and_roundtrips_all_registers_losslessly() {
    assert_eq!(core::mem::size_of::<SyscallTrapFrame>(), 144);
    assert_eq!(SYSCALL_TRAP_FRAME_BYTES, 144);

    let frame = SyscallTrapFrame {
        r15: 0x0102_0304_0506_0708,
        r14: 0x1112_1314_1516_1718,
        r13: 0x2122_2324_2526_2728,
        r12: 0x3132_3334_3536_3738,
        r11: 0x4142_4344_4546_4748,
        r10: 0x5152_5354_5556_5758,
        r9: 0x6162_6364_6566_6768,
        r8: 0x7172_7374_7576_7778,
        rdi: 0x8182_8384_8586_8788,
        rsi: 0x9192_9394_9596_9798,
        rbp: 0xa1a2_a3a4_a5a6_a7a8,
        rdx: 0xb1b2_b3b4_b5b6_b7b8,
        rcx: 0xc1c2_c3c4_c5c6_c7c8,
        rbx: 0xd1d2_d3d4_d5d6_d7d8,
        rax: 0xe1e2_e3e4_e5e6_e7e8,
        rip: 0x0000_0000_1000_2345,
        rsp: 0x0000_0000_7fff_f000,
        rflags: 0x0000_0000_0000_0246,
    };

    let bytes = frame.to_le_bytes();
    assert_eq!(bytes.len(), 144);

    let expected_words = [
        frame.r15,
        frame.r14,
        frame.r13,
        frame.r12,
        frame.r11,
        frame.r10,
        frame.r9,
        frame.r8,
        frame.rdi,
        frame.rsi,
        frame.rbp,
        frame.rdx,
        frame.rcx,
        frame.rbx,
        frame.rax,
        frame.rip,
        frame.rsp,
        frame.rflags,
    ];
    for (index, word) in expected_words.into_iter().enumerate() {
        assert_eq!(
            &bytes[index * 8..(index + 1) * 8],
            &word.to_le_bytes(),
            "mismatch at register slot {index}"
        );
    }

    let decoded = SyscallTrapFrame::from_le_bytes(&bytes);
    assert_eq!(decoded, frame);

    let zeroed = SyscallTrapFrame::default();
    assert_eq!(zeroed.to_le_bytes(), [0u8; 144]);
    assert_eq!(SyscallTrapFrame::from_le_bytes(&[0u8; 144]), zeroed);
}
