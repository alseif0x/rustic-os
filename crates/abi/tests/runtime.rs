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
    assert_eq!(SUPERVISOR, 0);
    assert_eq!(SHELL, 1);
    assert_eq!(VIRTIO_BLK_DRV, 2);
    assert_eq!(VFS_SRV, 3);
    assert_eq!(SPAWN_ELF_VMO, 14);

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

    for unknown in [15, 16, 20, u64::MAX] {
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
}
