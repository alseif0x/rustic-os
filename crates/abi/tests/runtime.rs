// SPDX-License-Identifier: Apache-2.0
use rustic_abi::{runtime::*, supervisor};

#[test]
fn control_shapes_reject_unknown_operations_and_reserved_words() {
    for (op, end) in [
        (INFO, 1),
        (IPC_INFO, 1),
        (SPAWN, 2),
        (START, 5),
        (CONNECT, 3),
        (CLOSE_ENDPOINT, 3),
        (MOVE_ENDPOINT, 5),
        (BLOCK_GRANT, 5),
        (CONSOLE_GRANT, 2),
        (PROCESS, 2),
        (KILL, 2),
        (REAP, 2),
        (SHUTDOWN, 1),
        (DEVICE, 1),
        (POWER_OFF, 1),
        (REBOOT, 1),
        (CPU_INFO, 1),
        (PROC_MEM, 2),
        (POWER_INFO, 1),
        (POWER_CONTROL, 3),
        (TPM_INFO, 1),
        (VM_GRANT, 2),
        (MEM_STATS, 1),
        (PRESSURE_WAIT, 2),
    ] {
        let mut w = [0; 8];
        w[0] = op;
        assert_eq!(validate_control(w), Ok(()));
        for i in end..8 {
            w[i] = 1;
            assert_eq!(validate_control(w), Err(Error::Invalid));
            w[i] = 0;
        }
        assert_eq!(decode(&encode(w)), Ok(w));
    }
    assert_eq!(MAX_WAIT_HANDLES, 32);
    assert_eq!(SUPERVISOR, 0);
    assert_eq!(SHELL, 1);
    assert_eq!(VIRTIO_BLK_DRV, 2);
    assert_eq!(VFS_SRV, 3);
    assert_eq!(VIRTIO_VSOCK_DRV, 4);
    assert_eq!(RBUS_BROKER, 5);
    assert_eq!(MCP_ADAPTER, 6);
    assert_eq!(VIRTIO_RNG_DRV, 7);
    assert_eq!(VIRTIO_NET_DRV, 8);
    assert_eq!(NET_SRV, 9);
    assert_eq!(NVME_DRV, 10);
    assert_eq!(COMPOSITOR, 11);
    assert_eq!(VIRTIO_INPUT_DRV, 12);
    assert_eq!(AHCI_DRV, 13);
    assert_eq!(E1000E_DRV, 14);
    assert_eq!(XHCI_DRV, 15);
    assert_eq!(VIRTIO_GPU_DRV, 16);
    assert_eq!(VIRTIO_SND_DRV, 17);
    assert_eq!(RTL8169_DRV, 18);
    assert_eq!(HDA_DRV, 19);
    assert_eq!(RAMDISK_DRV, 20);
    assert_eq!(PS2_DRV, 21);
    assert_eq!(I2C_HID_DRV, 22);
    assert_eq!(DRIVER_VM_SRV, 23);
    assert_eq!(SPAWN_ELF_VMO, 14);
    assert_eq!(POWER_OFF, 15);
    assert_eq!(REBOOT, 16);
    assert_eq!(CPU_INFO, 17);
    assert_eq!(PROC_MEM, 18);
    assert_eq!(POWER_INFO, 19);
    assert_eq!(POWER_CONTROL, 20);
    assert_eq!(TPM_INFO, 21);
    assert_eq!(SPAWN_DYN_ELF_VMO, 22);
    assert_eq!(VM_GRANT, 23);
    assert_eq!(MEM_STATS, 24);
    assert_eq!(PRESSURE_WAIT, 25);
    assert_eq!(SCHED_SET_CLASS, 26);
    assert_eq!(SCHED_CLASS_INTERACTIVE, 0);
    assert_eq!(SCHED_CLASS_NORMAL, 1);
    assert_eq!(SCHED_CLASS_BACKGROUND, 2);
    assert_eq!(PRESSURE_NORMAL, 0);
    assert_eq!(PRESSURE_ELEVATED, 1);
    assert_eq!(PRESSURE_CRITICAL, 2);
    assert_eq!(PRESSURE_EMERGENCY, 3);
    assert_eq!(EMERGENCY_RESERVE_MAX_FRAMES, 4096);

    // `SPAWN_ELF_VMO` requires non-zero `vmo_handle` and `byte_len`, zero `flags`, and zero padding.
    let valid_elf_vmo = [SPAWN_ELF_VMO, 0x0200_0001, 4096, 0, 0, 0, 0, 0];
    assert_eq!(validate_control(valid_elf_vmo), Ok(()));
    assert_eq!(decode(&encode(valid_elf_vmo)), Ok(valid_elf_vmo));
    for invalid in [
        [SPAWN_ELF_VMO, 0, 4096, 0, 0, 0, 0, 0],
        [SPAWN_ELF_VMO, 0x0200_0001, 0, 0, 0, 0, 0, 0],
        [SPAWN_ELF_VMO, 0, 0, 0, 0, 0, 0, 0],
        [SPAWN_ELF_VMO, 0x0200_0001, 4096, 1, 0, 0, 0, 0],
        [SPAWN_ELF_VMO, 0x0200_0001, 4096, 0, 1, 0, 0, 0],
        [SPAWN_ELF_VMO, 0x0200_0001, 4096, 0, 0, 1, 0, 0],
        [SPAWN_ELF_VMO, 0x0200_0001, 4096, 0, 0, 0, 1, 0],
        [SPAWN_ELF_VMO, 0x0200_0001, 4096, 0, 0, 0, 0, 1],
    ] {
        assert_eq!(validate_control(invalid), Err(Error::Invalid));
    }

    // `SPAWN_DYN_ELF_VMO` requires non-zero `w[1..=4]` (app/interp VMO & lengths) and zero `w[5..=7]`.
    let valid_dyn_elf_vmo = [
        SPAWN_DYN_ELF_VMO,
        0x0200_0001,
        8192,
        0x0200_0002,
        4096,
        0,
        0,
        0,
    ];
    assert_eq!(validate_control(valid_dyn_elf_vmo), Ok(()));
    assert_eq!(decode(&encode(valid_dyn_elf_vmo)), Ok(valid_dyn_elf_vmo));
    for invalid in [
        [SPAWN_DYN_ELF_VMO, 0, 8192, 0x0200_0002, 4096, 0, 0, 0],
        [
            SPAWN_DYN_ELF_VMO,
            0x0200_0001,
            0,
            0x0200_0002,
            4096,
            0,
            0,
            0,
        ],
        [SPAWN_DYN_ELF_VMO, 0x0200_0001, 8192, 0, 4096, 0, 0, 0],
        [
            SPAWN_DYN_ELF_VMO,
            0x0200_0001,
            8192,
            0x0200_0002,
            0,
            0,
            0,
            0,
        ],
        [SPAWN_DYN_ELF_VMO, 0, 0, 0, 0, 0, 0, 0],
        [
            SPAWN_DYN_ELF_VMO,
            0x0200_0001,
            8192,
            0x0200_0002,
            4096,
            1,
            0,
            0,
        ],
        [
            SPAWN_DYN_ELF_VMO,
            0x0200_0001,
            8192,
            0x0200_0002,
            4096,
            0,
            1,
            0,
        ],
        [
            SPAWN_DYN_ELF_VMO,
            0x0200_0001,
            8192,
            0x0200_0002,
            4096,
            0,
            0,
            1,
        ],
    ] {
        assert_eq!(validate_control(invalid), Err(Error::Invalid));
    }

    // `PRESSURE_WAIT` accepts threshold `0..=PRESSURE_EMERGENCY` and requires zero `w[2..=7]`.
    for level in [
        PRESSURE_NORMAL,
        PRESSURE_ELEVATED,
        PRESSURE_CRITICAL,
        PRESSURE_EMERGENCY,
    ] {
        let valid = [PRESSURE_WAIT, level, 0, 0, 0, 0, 0, 0];
        assert_eq!(validate_control(valid), Ok(()));
        assert_eq!(decode(&encode(valid)), Ok(valid));
    }
    for invalid in [
        [PRESSURE_WAIT, PRESSURE_EMERGENCY + 1, 0, 0, 0, 0, 0, 0],
        [PRESSURE_WAIT, u64::MAX, 0, 0, 0, 0, 0, 0],
        [PRESSURE_WAIT, PRESSURE_ELEVATED, 1, 0, 0, 0, 0, 0],
        [PRESSURE_WAIT, PRESSURE_ELEVATED, 0, 0, 0, 0, 0, 1],
    ] {
        assert_eq!(validate_control(invalid), Err(Error::Invalid));
    }

    // `SCHED_SET_CLASS` requires non-zero `pid`, class `0..=SCHED_CLASS_BACKGROUND`, zero `w[3..=7]`.
    for class in [
        SCHED_CLASS_INTERACTIVE,
        SCHED_CLASS_NORMAL,
        SCHED_CLASS_BACKGROUND,
    ] {
        let valid = [SCHED_SET_CLASS, 7, class, 0, 0, 0, 0, 0];
        assert_eq!(validate_control(valid), Ok(()));
        assert_eq!(decode(&encode(valid)), Ok(valid));
    }
    for invalid in [
        [SCHED_SET_CLASS, 0, SCHED_CLASS_NORMAL, 0, 0, 0, 0, 0],
        [
            SCHED_SET_CLASS,
            7,
            SCHED_CLASS_BACKGROUND + 1,
            0,
            0,
            0,
            0,
            0,
        ],
        [SCHED_SET_CLASS, 7, u64::MAX, 0, 0, 0, 0, 0],
        [SCHED_SET_CLASS, 7, SCHED_CLASS_INTERACTIVE, 1, 0, 0, 0, 0],
        [SCHED_SET_CLASS, 7, SCHED_CLASS_INTERACTIVE, 0, 1, 0, 0, 0],
        [SCHED_SET_CLASS, 7, SCHED_CLASS_INTERACTIVE, 0, 0, 1, 0, 0],
        [SCHED_SET_CLASS, 7, SCHED_CLASS_INTERACTIVE, 0, 0, 0, 1, 0],
        [SCHED_SET_CLASS, 7, SCHED_CLASS_INTERACTIVE, 0, 0, 0, 0, 1],
    ] {
        assert_eq!(validate_control(invalid), Err(Error::Invalid));
    }

    for unknown in [27, 28, u64::MAX] {
        assert_eq!(
            validate_control([unknown, 0, 0, 0, 0, 0, 0, 0]),
            Err(Error::Invalid)
        );
    }
    assert_eq!(decode(&[0; 63]), Err(Error::Size));
    for e in [
        Error::Denied,
        Error::Address,
        Error::WouldBlock,
        Error::Protocol,
    ] {
        assert_eq!(Error::decode(e.code()), Err(e));
    }
}

#[test]
fn supervisor_request_shapes_reject_unknown_opcodes_and_trailing_words() {
    assert!(supervisor::validate_request([
        supervisor::INFO,
        0,
        0,
        0,
        0,
        0,
        0,
        0
    ]));
    assert!(supervisor::validate_request([
        supervisor::PROCESS,
        3,
        0,
        0,
        0,
        0,
        0,
        0
    ]));
    assert!(supervisor::validate_request([
        supervisor::EXIT,
        0,
        0,
        0,
        0,
        0,
        0,
        0
    ]));
    assert!(!supervisor::validate_request([0; 8]));
    assert!(!supervisor::validate_request([
        supervisor::INFO,
        1,
        0,
        0,
        0,
        0,
        0,
        0
    ]));
    assert!(!supervisor::validate_request([
        supervisor::PROCESS,
        0,
        1,
        0,
        0,
        0,
        0,
        0
    ]));
    assert!(!supervisor::validate_request([
        supervisor::EXIT,
        1,
        0,
        0,
        0,
        0,
        0,
        0
    ]));
    assert!(!supervisor::validate_request([99, 0, 0, 0, 0, 0, 0, 0]));

    // M2.3 supervisor opcodes: EXEC_VMO, KILL_CHILD, POLL_CHILD, WAIT_CHILD.
    let fg_flags = supervisor::EXEC_FLAG_FOREGROUND
        | supervisor::EXEC_FLAG_CONSOLE
        | supervisor::EXEC_FLAG_VFS;
    assert!(supervisor::validate_request([
        supervisor::EXEC_VMO,
        0x0200_0001,
        8192,
        fg_flags,
        0x0200_0002,
        16,
        0,
        0
    ]));
    assert!(supervisor::validate_request([
        supervisor::EXEC_VMO,
        0x0200_0001,
        8192,
        supervisor::EXEC_FLAG_VFS,
        0,
        0,
        0,
        0
    ]));
    for invalid_exec in [
        // Zero elf_vmo or elf_len
        [supervisor::EXEC_VMO, 0, 8192, fg_flags, 0, 0, 0, 0],
        [supervisor::EXEC_VMO, 0x0200_0001, 0, fg_flags, 0, 0, 0, 0],
        // Unknown flag bit
        [supervisor::EXEC_VMO, 0x0200_0001, 8192, 16, 0, 0, 0, 0],
        // CONSOLE without FOREGROUND
        [
            supervisor::EXEC_VMO,
            0x0200_0001,
            8192,
            supervisor::EXEC_FLAG_CONSOLE,
            0,
            0,
            0,
            0,
        ],
        // Mismatched arg_vmo / arg_len
        [
            supervisor::EXEC_VMO,
            0x0200_0001,
            8192,
            fg_flags,
            0x0200_0002,
            0,
            0,
            0,
        ],
        [
            supervisor::EXEC_VMO,
            0x0200_0001,
            8192,
            fg_flags,
            0,
            12,
            0,
            0,
        ],
        // Non-zero trailing padding
        [
            supervisor::EXEC_VMO,
            0x0200_0001,
            8192,
            fg_flags,
            0,
            0,
            1,
            0,
        ],
        [
            supervisor::EXEC_VMO,
            0x0200_0001,
            8192,
            fg_flags,
            0,
            0,
            0,
            1,
        ],
    ] {
        assert!(!supervisor::validate_request(invalid_exec));
    }

    for op in [
        supervisor::KILL_CHILD,
        supervisor::POLL_CHILD,
        supervisor::WAIT_CHILD,
    ] {
        assert!(supervisor::validate_request([op, 5, 0, 0, 0, 0, 0, 0]));
        assert!(!supervisor::validate_request([op, 0, 0, 0, 0, 0, 0, 0]));
        assert!(!supervisor::validate_request([op, 5, 1, 0, 0, 0, 0, 0]));
    }

    // M4.2 RBus child launch opcodes and mutual exclusion of VFS/RBUS arg 0 flags.
    assert_eq!(supervisor::EXEC_FLAG_RBUS, 8);
    assert_eq!(supervisor::SPAWN_RBUS, 9);
    assert_eq!(supervisor::START_WAIT, 10);
    assert!(supervisor::validate_request([
        supervisor::EXEC_VMO,
        0x0200_0001,
        8192,
        supervisor::EXEC_FLAG_RBUS
            | supervisor::EXEC_FLAG_FOREGROUND
            | supervisor::EXEC_FLAG_CONSOLE,
        0x0200_0002,
        32,
        0,
        0
    ]));
    assert!(!supervisor::validate_request([
        supervisor::EXEC_VMO,
        0x0200_0001,
        8192,
        supervisor::EXEC_FLAG_VFS | supervisor::EXEC_FLAG_RBUS,
        0,
        0,
        0,
        0
    ]));
    assert!(supervisor::validate_request([
        supervisor::SPAWN_RBUS,
        0x0200_0001,
        8192,
        0,
        0x0200_0002,
        32,
        0,
        0
    ]));
    assert!(!supervisor::validate_request([
        supervisor::SPAWN_RBUS,
        0x0200_0001,
        8192,
        1,
        0,
        0,
        0,
        0
    ]));
    assert!(supervisor::validate_request([
        supervisor::START_WAIT,
        7,
        supervisor::EXEC_FLAG_FOREGROUND | supervisor::EXEC_FLAG_CONSOLE,
        0,
        0,
        0,
        0,
        0
    ]));
    assert!(!supervisor::validate_request([
        supervisor::START_WAIT,
        7,
        supervisor::EXEC_FLAG_CONSOLE,
        0,
        0,
        0,
        0,
        0
    ]));
    assert!(supervisor::validate_request([
        supervisor::INSTALL_OS,
        0,
        0,
        0,
        0,
        0,
        0,
        0
    ]));
    assert!(!supervisor::validate_request([
        supervisor::INSTALL_OS,
        1,
        0,
        0,
        0,
        0,
        0,
        0
    ]));
    assert_eq!(supervisor::PROGRAM_DISK_APP, u64::MAX);
}
