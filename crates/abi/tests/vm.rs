// SPDX-License-Identifier: Apache-2.0
use rustic_abi::vm::*;

#[test]
fn vm_syscall_numbers_occupy_52_to_57_without_colliding() {
    let vm_nums = [
        VM_CAPS,
        VM_CREATE,
        VM_MAP_EPT,
        VM_RUN,
        VM_DESTROY,
        VM_ATTACH_PCI,
    ];
    assert_eq!(vm_nums, [52, 53, 54, 55, 56, 57]);
    for num in vm_nums {
        assert!(num > rustic_abi::hw::PORT_OUT8);
    }
}

#[test]
fn ept_gpa_packing_validates_alignment_bounds_and_rights() {
    let packed = pack_ept_gpa(0x0010_0000, EPT_RWX).unwrap();
    assert_eq!(unpack_ept_gpa(packed), Some((0x0010_0000, EPT_RWX)));

    assert_eq!(pack_ept_gpa(0x1001, EPT_READ), None);
    assert_eq!(pack_ept_gpa(0x1000, 0), None);
    assert_eq!(pack_ept_gpa(0x1000, 0x8), None);
    assert_eq!(pack_ept_gpa(MAX_GUEST_PHYS_ADDR, EPT_READ), None);
    assert_eq!(unpack_ept_gpa(0x1000), None);
    assert_eq!(unpack_ept_gpa(0x1008), None);
    assert_eq!(unpack_ept_gpa(MAX_GUEST_PHYS_ADDR | EPT_READ), None);
}

#[test]
fn vcpu_state_round_trips_and_rejects_malformed_wire_bytes() {
    let mut state = VmVcpuState::new_long_mode(0x4000, 0x7FF0, 0x1000);
    state.rax = 0x1337;
    state.r15 = 0xDEAD_BEEF_CAFE_BABE;
    state.exit_reason = EXIT_IO;
    state.exit_instr_len = 2;
    state.io_port = 0x3F8;
    state.io_size = 1;
    state.io_data = 0x42;

    let bytes = state.encode();
    assert_eq!(bytes.len(), VmVcpuState::ENCODED_LEN);
    assert_eq!(VmVcpuState::decode(&bytes), Ok(state));

    assert_eq!(VmVcpuState::decode(&bytes[..200]), Err(Error::Size));
    let mut bad = bytes;
    bad[212] = 1;
    assert_eq!(VmVcpuState::decode(&bad), Err(Error::Protocol));
}
