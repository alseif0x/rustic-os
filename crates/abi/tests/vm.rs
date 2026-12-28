// SPDX-License-Identifier: Apache-2.0
use rustic_abi::vm::*;

#[test]
fn vm_syscall_numbers_occupy_52_to_57_59_and_63_without_colliding() {
    let vm_nums = [
        VM_CAPS,
        VM_CREATE,
        VM_MAP_EPT,
        VM_RUN,
        VM_DESTROY,
        VM_ATTACH_PCI,
        VM_MAP_PCI_BAR,
        VM_BIND_PCI_IRQ,
    ];
    assert_eq!(vm_nums, [52, 53, 54, 55, 56, 57, 59, 63]);
    for num in vm_nums {
        assert!(num > rustic_abi::hw::PORT_OUT8);
        assert_ne!(num, rustic_abi::memory::PROTECT);
        assert_ne!(num, rustic_abi::process::SET_SYSCALL_TRAP);
        assert_ne!(num, rustic_abi::hw::KLOG_READ);
        assert_ne!(num, rustic_abi::hw::PCI_LIST);
    }
    assert_eq!(VERSION, 2);
}

#[test]
fn guest_irq_vector_validation_and_forwarding_constants() {
    assert_eq!(CAP_PCI_IRQ_FORWARD, 1 << 9);
    assert_eq!(MAX_VM_BOUND_IRQS, 8);
    let prior_caps = CAP_VMX
        | CAP_EPT
        | CAP_UNRESTRICTED_GUEST
        | CAP_VPID
        | CAP_IOMMU
        | CAP_SVM
        | CAP_NPT
        | CAP_IRQ_INJECT
        | CAP_VMRESUME;
    assert_eq!(CAP_PCI_IRQ_FORWARD & prior_caps, 0);

    // 0 means unbind.
    assert_eq!(validate_guest_irq_vector(0), Some(0));
    // 1..=31 are reserved x86 CPU exception vectors and must be rejected.
    for exc in 1u64..=31 {
        assert_eq!(validate_guest_irq_vector(exc), None);
    }
    // 32..=255 are valid external x86 interrupt vectors.
    for vec in 32u64..=255 {
        assert_eq!(validate_guest_irq_vector(vec), Some(vec as u8));
    }
    // Out-of-range values (> 255) must be rejected.
    for bad in [256u64, 257, 0x1_0020, 0xFFFF, u64::MAX] {
        assert_eq!(validate_guest_irq_vector(bad), None);
    }
}

#[test]
fn pci_bar_gpa_packing_validates_alignment_bounds_and_bar_index() {
    let packed = pack_pci_bar_gpa(0xFE00_0000, 2).unwrap();
    assert_eq!(unpack_pci_bar_gpa(packed), Some((0xFE00_0000, 2)));
    assert_eq!(pack_pci_bar_gpa(0xFE00_0001, 0), None);
    assert_eq!(pack_pci_bar_gpa(0xFE00_0000, 6), None);
    assert_eq!(unpack_pci_bar_gpa(0xFE00_0000 | 6), None);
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
    state.gdtr_base = 0x2000;
    state.gdtr_limit = 0x2F;
    state.idtr_base = 0x3000;
    state.idtr_limit = 0x0FFF;
    state.queue_irq(0x30);
    state.vmresume_count = 42;

    let bytes = state.encode();
    assert_eq!(bytes.len(), VmVcpuState::ENCODED_LEN);
    assert_eq!(VmVcpuState::decode(&bytes), Ok(state));

    let rm = VmVcpuState::new_real_mode(0x07C0, 0x0000, 0xFFFE);
    assert_eq!(rm.cs_base, 0x7C00);
    assert_ne!(rm.flags & VCPU_FLAG_UNRESTRICTED_GUEST, 0);
    assert_eq!(VmVcpuState::decode(&rm.encode()), Ok(rm));

    let pm = VmVcpuState::new_protected_mode(0x0010_0000, 0x0009_0000);
    assert_eq!(pm.cr0 & 0x8000_0001, 0x1);
    assert_eq!(VmVcpuState::decode(&pm.encode()), Ok(pm));

    assert_eq!(VmVcpuState::decode(&bytes[..200]), Err(Error::Size));
    let mut bad = bytes;
    bad[212] = 1;
    assert_eq!(VmVcpuState::decode(&bad), Err(Error::Protocol));
    let mut bad2 = bytes;
    bad2[292] = 1;
    assert_eq!(VmVcpuState::decode(&bad2), Err(Error::Protocol));
}
