// SPDX-License-Identifier: Apache-2.0
use rustic_abi::{application, block, hw::*, ipc, memory, process, runtime, thread, vmo};

#[test]
fn hw_numbers_occupy_36_to_43_without_colliding() {
    assert_eq!(
        [
            PCI_FIND,
            PCI_INFO,
            PCI_ENABLE,
            MMIO_MAP,
            DMA_ALLOC,
            DEVICE_RELEASE,
            FB_INFO,
            FB_MAP,
        ],
        [36, 37, 38, 39, 40, 41, 42, 43]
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
    ];
    for number in existing {
        assert!(
            !(PCI_FIND..=FB_MAP).contains(&number),
            "reused syscall number {number}"
        );
    }
    assert_eq!(VERSION, 1);
    assert_eq!([IRQ_BIND, IRQ_ACK, PORT_IN8, PORT_OUT8], [48, 49, 50, 51]);
    assert!(is_allowed_io_port(PS2_DATA_PORT));
    assert!(is_allowed_io_port(PS2_STATUS_PORT));
    assert!(!is_allowed_io_port(0xCF8));
    assert!(!is_allowed_io_port(0x3F8));
    assert_eq!(runtime::PS2_DRV, 21);
    assert_eq!(IRQ_HANDLE_DOMAIN, 4);
    assert_eq!(MAX_MSIX_VECTORS, 32);
    assert_eq!(application::DEVICE, 1 << 5);
    assert_ne!(application::KNOWN & application::DEVICE, 0);
    assert_eq!(runtime::VIRTIO_BLK_DRV, 2);
    assert_eq!(runtime::COMPOSITOR, 11);
}

#[test]
fn flags_dma_bounds_and_vendor_device_packing_validate_strictly() {
    assert_eq!(ENABLE_MEM, 1);
    assert_eq!(ENABLE_BUS_MASTER, 2);
    assert_eq!(DISABLE_INTX, 4);
    assert_eq!(ENABLE_ALL, 7);

    for mask in 0..=ENABLE_ALL {
        assert!(enable_flags_valid(mask));
    }
    for bit in 3..64 {
        assert!(!enable_flags_valid(1 << bit), "accepted flag bit {bit}");
        assert!(!enable_flags_valid(ENABLE_ALL | (1 << bit)));
    }

    assert!(!dma_pages_valid(0));
    assert!(dma_pages_valid(1));
    assert!(dma_pages_valid(MAX_DMA_PAGES));
    assert!(!dma_pages_valid(MAX_DMA_PAGES + 1));
    assert!(!dma_pages_valid(u64::MAX));

    let packed = pack_vendor_device(0x1af4, 0x1042);
    assert_eq!(packed, 0x1af4_1042);
    assert_eq!(unpack_vendor_device(packed), Some((0x1af4, 0x1042)));
    assert_eq!(unpack_vendor_device(1u64 << 32), None);
    assert_eq!(unpack_vendor_device(u64::MAX), None);

    assert_eq!(PCI_MATCH_CLASS, 0xFFFE);
    let nvme_class = pack_class_match(0x01, 0x08);
    assert_eq!(nvme_class, 0xfffe_0108);
    assert_eq!(
        unpack_vendor_device(nvme_class),
        Some((PCI_MATCH_CLASS, 0x0108))
    );
    let xhci_class = pack_class_match(0x0c, 0x03);
    assert_eq!(
        unpack_vendor_device(xhci_class),
        Some((PCI_MATCH_CLASS, 0x0c03))
    );
    assert_ne!(PCI_MATCH_CLASS, 0xffff);
}

#[test]
fn pci_device_info_round_trips_and_rejects_malformed_wire_bytes() {
    assert_eq!(PciBarInfo::ENCODED_LEN, 24);
    assert_eq!(VirtioCapInfo::ENCODED_LEN, 16);
    assert_eq!(PciDeviceInfo::ENCODED_LEN, 256);
    assert!(irq_bind_flags_valid(0));
    assert!(irq_bind_flags_valid(IRQ_BIND_PREFER_MSI));
    assert!(!irq_bind_flags_valid(2));

    let mut info = PciDeviceInfo {
        bus: 0,
        device: 7,
        function: 0,
        vendor_id: 0x1af4,
        device_id: 0x1042,
        subsys_vendor_id: 0x8086,
        subsys_device_id: 0x0094,
        prog_if: 0x00,
        revision: 0x01,
        bars: [PciBarInfo::default(); MAX_BARS],
        virtio_caps: [VirtioCapInfo::default(); MAX_VIRTIO_CAPS],
        virtio_cap_count: 3,
    };
    info.bars[0] = PciBarInfo {
        kind: BAR_MEM32,
        prefetchable: false,
        address: 0xfe00_0000,
        size: 0x1000,
    };
    info.bars[4] = PciBarInfo {
        kind: BAR_MEM64,
        prefetchable: true,
        address: 0x8000_0000_0000,
        size: 0x4000,
    };
    info.virtio_caps[0] = VirtioCapInfo {
        cfg_type: VIRTIO_PCI_CAP_COMMON_CFG,
        bar: 4,
        offset: 0x0000,
        length: 0x1000,
        notify_off_multiplier: 0,
    };
    info.virtio_caps[1] = VirtioCapInfo {
        cfg_type: VIRTIO_PCI_CAP_NOTIFY_CFG,
        bar: 4,
        offset: 0x3000,
        length: 0x1000,
        notify_off_multiplier: 4,
    };
    info.virtio_caps[2] = VirtioCapInfo {
        cfg_type: VIRTIO_PCI_CAP_DEVICE_CFG,
        bar: 4,
        offset: 0x2000,
        length: 0x1000,
        notify_off_multiplier: 0,
    };

    assert!(info.bars[0].is_mmio());
    assert!(info.bars[4].is_mmio());
    assert!(!info.bars[1].is_present());
    assert!(!info.bars[1].is_mmio());
    assert_eq!(info.virtio_caps().len(), 3);
    assert_eq!(
        info.find_virtio_cap(VIRTIO_PCI_CAP_NOTIFY_CFG),
        Some(info.virtio_caps[1])
    );
    assert_eq!(info.find_virtio_cap(VIRTIO_PCI_CAP_ISR_CFG), None);

    let encoded = info.encode();
    let decoded = PciDeviceInfo::decode(&encoded).unwrap();
    assert_eq!(decoded, info);

    // Truncated or oversized buffers fail with Error::Size.
    assert_eq!(
        PciDeviceInfo::decode(&encoded[..PciDeviceInfo::ENCODED_LEN - 1]),
        Err(Error::Size)
    );
    let oversized = [0u8; PciDeviceInfo::ENCODED_LEN + 1];
    assert_eq!(PciDeviceInfo::decode(&oversized), Err(Error::Size));

    // Invalid BDF device/function and capability count fail with Error::Protocol.
    let mut bad = encoded;
    bad[1] = 32;
    assert_eq!(PciDeviceInfo::decode(&bad), Err(Error::Protocol));

    let mut bad = encoded;
    bad[2] = 8;
    assert_eq!(PciDeviceInfo::decode(&bad), Err(Error::Protocol));

    let mut bad = encoded;
    bad[3] = (MAX_VIRTIO_CAPS + 1) as u8;
    assert_eq!(PciDeviceInfo::decode(&bad), Err(Error::Protocol));

    // Invalid BAR kind, prefetchable value, reserved bytes, or non-zero BAR_NONE fields fail.
    let mut bad = encoded;
    bad[8] = BAR_IO + 1;
    assert_eq!(PciDeviceInfo::decode(&bad), Err(Error::Protocol));

    let mut bad = encoded;
    bad[9] = 2;
    assert_eq!(PciDeviceInfo::decode(&bad), Err(Error::Protocol));

    let mut bad = encoded;
    bad[10] = 1;
    assert_eq!(PciDeviceInfo::decode(&bad), Err(Error::Protocol));

    let mut bad = encoded;
    bad[8 + PciBarInfo::ENCODED_LEN + 8] = 1; // BAR 1 is BAR_NONE with non-zero address
    assert_eq!(PciDeviceInfo::decode(&bad), Err(Error::Protocol));

    // Non-zero reserved bytes in active cap or non-zero trailing cap slot fail.
    let caps_base = 8 + MAX_BARS * PciBarInfo::ENCODED_LEN;
    let mut bad = encoded;
    bad[caps_base + 2] = 1;
    assert_eq!(PciDeviceInfo::decode(&bad), Err(Error::Protocol));

    let mut bad = encoded;
    bad[caps_base + 3 * VirtioCapInfo::ENCODED_LEN] = VIRTIO_PCI_CAP_ISR_CFG;
    assert_eq!(PciDeviceInfo::decode(&bad), Err(Error::Protocol));
}

#[test]
fn domain_three_handles_and_hw_windows_decode_as_success() {
    let sample_handle = (3u64 << 56) | 1;
    assert_eq!(Error::decode(sample_handle), Ok(sample_handle));
    assert_eq!(Error::decode(0x4000_0000), Ok(0x4000_0000));
    assert_eq!(Error::decode(0x5000_0000), Ok(0x5000_0000));
    assert_eq!(Error::decode(Error::Busy.code()), Err(Error::Busy));
    assert_eq!(Error::decode(Error::Denied.code()), Err(Error::Denied));
}

#[test]
fn framebuffer_info_round_trips_and_rejects_malformed_wire_bytes() {
    assert_eq!(FramebufferInfo::ENCODED_LEN, 32);

    let gop32 = FramebufferInfo {
        width: 1024,
        height: 768,
        pitch: 1024 * 4,
        bpp: 32,
        red_shift: 16,
        green_shift: 8,
        blue_shift: 0,
        flags: 0,
        size_bytes: 1024 * 4 * 768,
    };
    let encoded = gop32.encode();
    assert_eq!(&encoded[17..24], &[0u8; 7]);
    assert_eq!(FramebufferInfo::decode(&encoded), Ok(gop32));

    let gop24 = FramebufferInfo {
        width: 640,
        height: 480,
        pitch: 640 * 3 + 16,
        bpp: 24,
        red_shift: 16,
        green_shift: 8,
        blue_shift: 0,
        flags: 1,
        size_bytes: (640 * 3 + 16) * 480,
    };
    assert_eq!(FramebufferInfo::decode(&gop24.encode()), Ok(gop24));

    // Wrong length -> Error::Size.
    assert_eq!(
        FramebufferInfo::decode(&encoded[..FramebufferInfo::ENCODED_LEN - 1]),
        Err(Error::Size)
    );
    let oversized = [0u8; FramebufferInfo::ENCODED_LEN + 1];
    assert_eq!(FramebufferInfo::decode(&oversized), Err(Error::Size));

    // Non-zero reserved byte -> Error::Protocol.
    let mut bad = encoded;
    bad[17] = 1;
    assert_eq!(FramebufferInfo::decode(&bad), Err(Error::Protocol));

    // Unsupported bpp -> Error::Protocol.
    let mut bad = encoded;
    bad[12] = 16;
    assert_eq!(FramebufferInfo::decode(&bad), Err(Error::Protocol));

    // Zero dimensions -> Error::Protocol.
    let mut bad = encoded;
    bad[0..4].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(FramebufferInfo::decode(&bad), Err(Error::Protocol));

    // Pitch smaller than width * (bpp / 8) -> Error::Protocol.
    let mut bad = encoded;
    bad[8..12].copy_from_slice(&(1024u32 * 4 - 4).to_le_bytes());
    assert_eq!(FramebufferInfo::decode(&bad), Err(Error::Protocol));

    // size_bytes smaller than pitch * height -> Error::Protocol.
    let mut bad = encoded;
    bad[24..32].copy_from_slice(&(1024u64 * 4 * 768 - 1).to_le_bytes());
    assert_eq!(FramebufferInfo::decode(&bad), Err(Error::Protocol));

    // Channel shift >= 32 -> Error::Protocol.
    let mut bad = encoded;
    bad[13] = 32;
    assert_eq!(FramebufferInfo::decode(&bad), Err(Error::Protocol));
}
