// SPDX-License-Identifier: Apache-2.0
use rustic_kernel::pci::{
    Bar, BarKind, Bdf, CAP_ID_MSI, CAP_ID_MSIX, CAP_ID_POWER_MANAGEMENT, CAP_ID_VENDOR, MsiCap,
    MsixCap, PciDevice, PhysRange, VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG,
    VIRTIO_PCI_CAP_ISR_CFG, VIRTIO_PCI_CAP_NOTIFY_CFG, VirtioPciCap, decode_bar32, decode_bar64,
    ecam_bus_address, ecam_offset, find_capability, place_bar, walk_capabilities,
};

const STATUS_CAP_LIST: u16 = 1 << 4;

fn write_u32(space: &mut [u8; 256], offset: usize, value: u32) {
    space[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn read_u32_from(space: &[u8; 256]) -> impl Fn(u16) -> u32 + '_ {
    move |offset: u16| {
        let idx = usize::from(offset);
        u32::from_le_bytes([space[idx], space[idx + 1], space[idx + 2], space[idx + 3]])
    }
}

#[test]
fn decodes_io_memory32_and_memory64_bars_and_rejects_invalid() {
    // 16-bit I/O BAR (64 bytes at port 0xc000)
    assert_eq!(
        decode_bar32(0, 0x0000_c001, 0x0000_ffc1),
        Some(Bar {
            index: 0,
            kind: BarKind::Io,
            address: 0xc000,
            size: 0x40,
            prefetchable: false,
        })
    );

    // 32-bit I/O BAR (256 bytes at port 0xd100)
    assert_eq!(
        decode_bar32(1, 0x0000_d101, 0xffff_ff01),
        Some(Bar {
            index: 1,
            kind: BarKind::Io,
            address: 0xd100,
            size: 0x100,
            prefetchable: false,
        })
    );

    // 32-bit non-prefetchable Memory BAR (4 KiB at 0xfe00_0000)
    assert_eq!(
        decode_bar32(2, 0xfe00_0000, 0xffff_f000),
        Some(Bar {
            index: 2,
            kind: BarKind::Memory32,
            address: 0xfe00_0000,
            size: 0x1000,
            prefetchable: false,
        })
    );

    // 32-bit prefetchable Memory BAR (16 MiB at 0xe000_0000)
    assert_eq!(
        decode_bar32(3, 0xe000_0008, 0xff00_0008),
        Some(Bar {
            index: 3,
            kind: BarKind::Memory32,
            address: 0xe000_0000,
            size: 0x0100_0000,
            prefetchable: true,
        })
    );

    // 64-bit prefetchable Memory BAR (64 KiB at 0x0000_0004_0000_0000)
    assert_eq!(
        decode_bar64(4, 0x0000_000c, 0x0000_0004, 0xffff_000c, 0xffff_ffff),
        Some(Bar {
            index: 4,
            kind: BarKind::Memory64,
            address: 0x0000_0004_0000_0000,
            size: 0x1_0000,
            prefetchable: true,
        })
    );

    // 64-bit BAR spanning > 4 GiB (8 GiB at 0x0000_0020_0000_0000)
    assert_eq!(
        decode_bar64(0, 0x0000_0004, 0x0000_0020, 0x0000_0004, 0xffff_fffe),
        Some(Bar {
            index: 0,
            kind: BarKind::Memory64,
            address: 0x0000_0020_0000_0000,
            size: 0x0000_0002_0000_0000,
            prefetchable: false,
        })
    );

    // Unimplemented, out-of-range, wrong type, and non-power-of-two masks
    assert_eq!(decode_bar32(0, 0, 0), None);
    assert_eq!(decode_bar32(6, 0xfe00_0000, 0xffff_f000), None);
    // 64-bit BAR type rejected by decode_bar32
    assert_eq!(decode_bar32(0, 0xfe00_0004, 0xffff_f004), None);
    // Non-contiguous size mask rejected
    assert_eq!(decode_bar32(0, 0xfe00_0000, 0xffff_a000), None);
    // Slot 5 cannot hold a 64-bit BAR
    assert_eq!(
        decode_bar64(5, 0x0000_0004, 0, 0xffff_f004, 0xffff_ffff),
        None
    );
    // 32-bit BAR rejected by decode_bar64
    assert_eq!(
        decode_bar64(0, 0x0000_0000, 0, 0xffff_f000, 0xffff_ffff),
        None
    );
    assert_eq!(decode_bar64(0, 0x0000_0004, 0, 0, 0), None);
}

#[test]
fn ecam_addressing_math_checks_bounds() {
    assert_eq!(ecam_bus_address(0xb000_0000, 0), Some(0xb000_0000));
    assert_eq!(ecam_bus_address(0xb000_0000, 3), Some(0xb030_0000));
    assert_eq!(ecam_bus_address(u64::MAX, 1), None);

    assert_eq!(ecam_offset(0, 0, 0), Some(0));
    assert_eq!(ecam_offset(6, 0, 0x10), Some((6 << 15) | 0x10));
    assert_eq!(
        ecam_offset(31, 7, 0xffc),
        Some((31 << 15) | (7 << 12) | 0xffc)
    );
    assert_eq!(ecam_offset(32, 0, 0), None);
    assert_eq!(ecam_offset(0, 8, 0), None);
    assert_eq!(ecam_offset(0, 0, 4096), None);
}

#[test]
fn walks_virtio_msix_and_msi_capabilities() {
    let mut cfg = [0u8; 256];

    // 0x40 -> VirtIO COMMON_CFG (next = 0x50)
    write_u32(
        &mut cfg,
        0x40,
        u32::from(CAP_ID_VENDOR)
            | (0x50u32 << 8)
            | (16u32 << 16)
            | (u32::from(VIRTIO_PCI_CAP_COMMON_CFG) << 24),
    );
    write_u32(&mut cfg, 0x44, 4); // bar 4
    write_u32(&mut cfg, 0x48, 0x0000);
    write_u32(&mut cfg, 0x4c, 0x1000);

    // 0x50 -> VirtIO NOTIFY_CFG (len 20, next = 0x64)
    write_u32(
        &mut cfg,
        0x50,
        u32::from(CAP_ID_VENDOR)
            | (0x64u32 << 8)
            | (20u32 << 16)
            | (u32::from(VIRTIO_PCI_CAP_NOTIFY_CFG) << 24),
    );
    write_u32(&mut cfg, 0x54, 4);
    write_u32(&mut cfg, 0x58, 0x3000);
    write_u32(&mut cfg, 0x5c, 0x1000);
    write_u32(&mut cfg, 0x60, 4); // notify_off_multiplier

    // 0x64 -> VirtIO ISR_CFG (next = 0x74)
    write_u32(
        &mut cfg,
        0x64,
        u32::from(CAP_ID_VENDOR)
            | (0x74u32 << 8)
            | (16u32 << 16)
            | (u32::from(VIRTIO_PCI_CAP_ISR_CFG) << 24),
    );
    write_u32(&mut cfg, 0x68, 4);
    write_u32(&mut cfg, 0x6c, 0x1000);
    write_u32(&mut cfg, 0x70, 0x1000);

    // 0x74 -> VirtIO DEVICE_CFG (next = 0x84)
    write_u32(
        &mut cfg,
        0x74,
        u32::from(CAP_ID_VENDOR)
            | (0x84u32 << 8)
            | (16u32 << 16)
            | (u32::from(VIRTIO_PCI_CAP_DEVICE_CFG) << 24),
    );
    write_u32(&mut cfg, 0x78, 4);
    write_u32(&mut cfg, 0x7c, 0x2000);
    write_u32(&mut cfg, 0x80, 0x1000);

    // 0x84 -> MSI-X (table_size = 4 => encoded 3, BAR 1 @ 0x2000/0x3000, next = 0x90)
    write_u32(
        &mut cfg,
        0x84,
        u32::from(CAP_ID_MSIX) | (0x90u32 << 8) | (3u32 << 16),
    );
    write_u32(&mut cfg, 0x88, 0x2000 | 1);
    write_u32(&mut cfg, 0x8c, 0x3000 | 1);

    // 0x90 -> MSI 64-bit (bit 7 of message control, next = 0)
    write_u32(&mut cfg, 0x90, u32::from(CAP_ID_MSI) | ((1u32 << 7) << 16));

    let (virtio, msix, msi) = walk_capabilities(read_u32_from(&cfg), STATUS_CAP_LIST, 0x40);
    assert_eq!(
        virtio,
        vec![
            VirtioPciCap {
                cfg_type: VIRTIO_PCI_CAP_COMMON_CFG,
                bar: 4,
                offset: 0x0000,
                length: 0x1000,
                notify_off_multiplier: 0,
            },
            VirtioPciCap {
                cfg_type: VIRTIO_PCI_CAP_NOTIFY_CFG,
                bar: 4,
                offset: 0x3000,
                length: 0x1000,
                notify_off_multiplier: 4,
            },
            VirtioPciCap {
                cfg_type: VIRTIO_PCI_CAP_ISR_CFG,
                bar: 4,
                offset: 0x1000,
                length: 0x1000,
                notify_off_multiplier: 0,
            },
            VirtioPciCap {
                cfg_type: VIRTIO_PCI_CAP_DEVICE_CFG,
                bar: 4,
                offset: 0x2000,
                length: 0x1000,
                notify_off_multiplier: 0,
            },
        ]
    );
    assert_eq!(
        msix,
        Some(MsixCap {
            cap_offset: 0x84,
            table_size: 4,
            table_bar: 1,
            table_offset: 0x2000,
            pba_bar: 1,
            pba_offset: 0x3000,
        })
    );
    assert_eq!(
        msi,
        Some(MsiCap {
            cap_offset: 0x90,
            is_64bit: true,
        })
    );

    // Verify PciDevice holds decoded capabilities cleanly
    let dev = PciDevice {
        bdf: Bdf {
            bus: 0,
            device: 4,
            function: 0,
        },
        vendor_id: 0x1af4,
        device_id: 0x1042,
        subsys_vendor_id: 0x1af4,
        subsys_device_id: 0x0002,
        class: 0x01,
        subclass: 0x00,
        prog_if: 0x00,
        revision: 1,
        header_type: 0,
        interrupt_line: 11,
        interrupt_pin: 1,
        bars: [None; 6],
        virtio_caps: virtio,
        msix,
        msi,
    };
    assert_eq!(dev.virtio_caps.len(), 4);
    assert_eq!(dev.msix.unwrap().table_size, 4);
}

#[test]
fn capability_walker_guards_against_status_off_cycles_and_malformed_pointers() {
    // Status capability list bit cleared -> never reads config space
    let (v, x, m) = walk_capabilities(|_| panic!("must not read"), 0, 0x40);
    assert!(v.is_empty() && x.is_none() && m.is_none());

    // Pointer below 0x40 terminates immediately
    let (v, x, m) = walk_capabilities(|_| panic!("must not read"), STATUS_CAP_LIST, 0x3c);
    assert!(v.is_empty() && x.is_none() && m.is_none());

    // Two-node cycle: 0x40 -> 0x50 -> 0x40 (low 2 bits of cap_ptr 0x43 masked to 0x40)
    let mut cycle = [0u8; 256];
    write_u32(&mut cycle, 0x40, u32::from(CAP_ID_MSI) | (0x50u32 << 8));
    write_u32(&mut cycle, 0x50, 0x10u32 | (0x40u32 << 8));
    let (v, x, m) = walk_capabilities(read_u32_from(&cycle), STATUS_CAP_LIST, 0x43);
    assert!(v.is_empty());
    assert!(x.is_none());
    assert_eq!(
        m,
        Some(MsiCap {
            cap_offset: 0x40,
            is_64bit: false,
        })
    );

    // Floating 0xffff_ffff config space breaks safely
    let (v, x, m) = walk_capabilities(|_| u32::MAX, STATUS_CAP_LIST, 0x40);
    assert!(v.is_empty() && x.is_none() && m.is_none());

    // Truncated MSI-X at 0xf8 (only 8 bytes left before 256) is safely ignored
    let mut trunc = [0u8; 256];
    write_u32(&mut trunc, 0xf8, u32::from(CAP_ID_MSIX));
    let (v, x, m) = walk_capabilities(read_u32_from(&trunc), STATUS_CAP_LIST, 0xf8);
    assert!(v.is_empty() && x.is_none() && m.is_none());
}

fn range(start: u64, end: u64) -> PhysRange {
    PhysRange { start, end }
}

#[test]
fn unset_bars_land_in_free_space_firmware_already_routes() {
    let routed = [
        range(0x8000_0000, 0x8100_0000),
        range(0x8120_0000, 0x8121_0000),
        range(0x60_0000_0000, 0x60_1000_0000),
        range(0x60_3d18_0000, 0x60_3d19_0000),
    ];
    // 64-bit BARs go directly below the highest routed range above 4 GiB, aligned and free.
    let first = place_bar(0x1000, true, &routed, &[]).unwrap();
    assert_eq!(first, 0x60_3d17_f000);
    let mut grown = routed.to_vec();
    grown.push(range(first, first + 0x1000));
    assert_eq!(place_bar(0x1000, true, &grown, &[]), Some(0x60_3d17_e000));
    assert_eq!(
        place_bar(0x10_0000, true, &grown, &[]),
        Some(0x60_3d00_0000)
    );
    // 32-bit BARs stay below 4 GiB and step over reserved ranges such as ECAM.
    let ecam = [range(0x8110_0000, 0x8120_0000)];
    assert_eq!(place_bar(0x1000, false, &routed, &ecam), Some(0x810f_f000));
    // Sub-page BARs still get a page of their own.
    assert_eq!(place_bar(0x100, false, &routed, &[]), Some(0x811f_f000));
}

#[test]
fn unset_bars_stay_unset_when_no_safe_gap_exists() {
    assert_eq!(place_bar(0x1000, true, &[], &[]), None);
    // A lone range has no interior gap; nothing may be placed outside it.
    let lone = [range(0x8000_0000, 0x8100_0000)];
    assert_eq!(place_bar(0x1000, true, &lone, &[]), None);
    // Chipset-fixed MMIO near 4 GiB never anchors a placement.
    let chipset = [
        range(0xfd00_0000, 0xfd10_0000),
        range(0xfed0_0000, 0xfed1_0000),
    ];
    assert_eq!(place_bar(0x1000, false, &chipset, &[]), None);
    assert_eq!(place_bar(0x1800, false, &lone, &[]), None);
    assert_eq!(place_bar(0, false, &lone, &[]), None);
}

#[test]
fn find_capability_locates_power_management_and_survives_loops() {
    let mut space = [0u8; 256];
    write_u32(&mut space, 0x40, 0x0000_5005);
    write_u32(&mut space, 0x50, 0x0003_4001);
    let read = read_u32_from(&space);
    let find = |status, id| find_capability(&read, status, 0x40, id);
    assert_eq!(find(STATUS_CAP_LIST, CAP_ID_POWER_MANAGEMENT), Some(0x50));
    assert_eq!(find(STATUS_CAP_LIST, CAP_ID_MSIX), None); // 0x40 <-> 0x50 loop terminates
    assert_eq!(find(0, CAP_ID_POWER_MANAGEMENT), None);
}
