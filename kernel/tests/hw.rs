// SPDX-License-Identifier: Apache-2.0
use rustic_abi::hw::{
    BAR_IO, BAR_MEM32, BAR_MEM64, BAR_NONE, MAX_DMA_PAGES, PCI_MATCH_CLASS,
    VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG, VIRTIO_PCI_CAP_NOTIFY_CFG,
};
use rustic_kernel::{
    hw::{DMA_WINDOW_BASE, FramebufferDesc, HwError, HwTable, MAX_DMA_PER_OWNER, MMIO_WINDOW_BASE},
    memory::PAGE_SIZE,
    pci::{Bar, BarKind, Bdf, PciDevice, VIRTIO_VENDOR_ID, VirtioPciCap},
};

fn virtio_blk_device(dev: u8, bar4_phys: u64) -> PciDevice {
    let mut bars = [None; 6];
    bars[0] = Some(Bar {
        index: 0,
        kind: BarKind::Io,
        address: 0xc000,
        size: 64,
        prefetchable: false,
    });
    bars[1] = Some(Bar {
        index: 1,
        kind: BarKind::Memory32,
        address: 0xfe00_0000 + u64::from(dev) * 0x1000,
        size: 0x1000,
        prefetchable: false,
    });
    bars[4] = Some(Bar {
        index: 4,
        kind: BarKind::Memory64,
        address: bar4_phys,
        size: 0x4000,
        prefetchable: true,
    });
    PciDevice {
        bdf: Bdf {
            bus: 0,
            device: dev,
            function: 0,
        },
        vendor_id: VIRTIO_VENDOR_ID,
        device_id: 0x1042,
        subsys_vendor_id: VIRTIO_VENDOR_ID,
        subsys_device_id: 0x0002,
        class: 0x01,
        subclass: 0x00,
        prog_if: 0x00,
        revision: 1,
        header_type: 0,
        interrupt_line: 11,
        interrupt_pin: 1,
        bars,
        virtio_caps: vec![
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
                cfg_type: VIRTIO_PCI_CAP_DEVICE_CFG,
                bar: 4,
                offset: 0x2000,
                length: 0x1000,
                notify_off_multiplier: 0,
            },
        ],
        msix: None,
        msi: None,
    }
}

#[test]
fn exclusive_claim_prevents_double_claim_and_allows_reclaim_after_release() {
    let mut table = HwTable::new();
    assert_eq!(table.live_counts(), (0, 0, 0));
    table.register_devices(vec![
        virtio_blk_device(5, 0x8000_0000),
        virtio_blk_device(7, 0x8001_0000),
    ]);
    assert_eq!(table.device_count(), 2);

    // Invalid vendor or out-of-range index returns NotFound.
    assert_eq!(
        table.find_and_claim(1, 0, 0x1042, 0),
        Err(HwError::NotFound)
    );
    assert_eq!(
        table.find_and_claim(1, 0xffff, 0x1042, 0),
        Err(HwError::NotFound)
    );
    assert_eq!(
        table.find_and_claim(1, VIRTIO_VENDOR_ID, 0x1042, 2),
        Err(HwError::NotFound)
    );

    let h0 = table
        .find_and_claim(1, VIRTIO_VENDOR_ID, 0x1042, 0)
        .unwrap();
    assert_eq!(h0 >> 56, 3, "hardware handles occupy domain 3");
    assert_eq!(table.live_counts(), (1, 0, 0));

    // Second claim by same or different owner fails with Busy.
    assert_eq!(
        table.find_and_claim(1, VIRTIO_VENDOR_ID, 0x1042, 0),
        Err(HwError::Busy)
    );
    assert_eq!(
        table.find_and_claim(2, VIRTIO_VENDOR_ID, 0x1042, 0),
        Err(HwError::Busy)
    );

    // Second matching device at index 1 can still be claimed independently.
    let h1 = table
        .find_and_claim(2, VIRTIO_VENDOR_ID, 0x1042, 1)
        .unwrap();
    assert_eq!(table.live_counts(), (2, 0, 0));

    // Foreign owner cannot inspect, resolve, or release another owner's handle.
    assert_eq!(table.device_info(2, h0), Err(HwError::Handle));
    assert_eq!(table.resolve_bdf(2, h0), Err(HwError::Handle));
    assert_eq!(table.release_device(2, h0), Err(HwError::Handle));

    // Device info accurately mirrors BDF, BARs, and VirtIO capabilities.
    let info = table.device_info(1, h0).unwrap();
    assert_eq!((info.bus, info.device, info.function), (0, 5, 0));
    assert_eq!(info.vendor_id, VIRTIO_VENDOR_ID);
    assert_eq!(info.device_id, 0x1042);
    assert_eq!(info.bars[0].kind, BAR_IO);
    assert_eq!(info.bars[1].kind, BAR_MEM32);
    assert_eq!(info.bars[2].kind, BAR_NONE);
    assert_eq!(info.bars[4].kind, BAR_MEM64);
    assert_eq!(info.bars[4].address, 0x8000_0000);
    assert_eq!(info.bars[4].size, 0x4000);
    assert_eq!(info.virtio_cap_count, 3);
    assert_eq!(
        info.find_virtio_cap(VIRTIO_PCI_CAP_NOTIFY_CFG)
            .unwrap()
            .notify_off_multiplier,
        4
    );

    // Releasing allows immediate re-claim by another owner.
    let (bdf, irqs, ranges) = table.release_device(1, h0).unwrap();
    assert!(irqs.is_empty());
    assert_eq!(
        bdf,
        Bdf {
            bus: 0,
            device: 5,
            function: 0,
        }
    );
    assert!(ranges.is_empty());
    assert_eq!(table.live_counts(), (1, 0, 0));

    let h0_reclaimed = table
        .find_and_claim(3, VIRTIO_VENDOR_ID, 0x1042, 0)
        .unwrap();
    assert_ne!(h0_reclaimed, h0);
    assert_eq!(table.live_counts(), (2, 0, 0));

    table.release_device(2, h1).unwrap();
    table.release_device(3, h0_reclaimed).unwrap();
    assert_eq!(table.live_counts(), (0, 0, 0));
}

#[test]
fn mmio_mapping_validates_bars_packs_window_and_reclaims_on_release_and_rollback() {
    let mut table = HwTable::new();
    table.register_devices(vec![virtio_blk_device(7, 0x8001_0000)]);
    let h = table
        .find_and_claim(10, VIRTIO_VENDOR_ID, 0x1042, 0)
        .unwrap();

    // Out-of-range BAR index, I/O BAR, and absent BAR are rejected.
    assert_eq!(table.prepare_mmio_map(10, h, 6), Err(HwError::Invalid));
    assert_eq!(table.prepare_mmio_map(10, h, 0), Err(HwError::Invalid));
    assert_eq!(table.prepare_mmio_map(10, h, 2), Err(HwError::NotFound));
    assert_eq!(table.prepare_mmio_map(99, h, 4), Err(HwError::Handle));

    // BAR 4 (64-bit, 4 pages) maps at MMIO_WINDOW_BASE; BAR 1 (32-bit, 1 page) packs after it.
    let (va4, phys4, pages4) = table.prepare_mmio_map(10, h, 4).unwrap();
    assert_eq!((va4, phys4, pages4), (MMIO_WINDOW_BASE, 0x8001_0000, 4));
    assert_eq!(table.prepare_mmio_map(10, h, 4), Err(HwError::Busy));

    let (va1, phys1, pages1) = table.prepare_mmio_map(10, h, 1).unwrap();
    assert_eq!(
        (va1, phys1, pages1),
        (MMIO_WINDOW_BASE + 4 * PAGE_SIZE, 0xfe00_7000, 1)
    );
    assert_eq!(table.live_counts(), (1, 2, 0));

    // Rollback removes only the rolled-back mapping so the VA slot is reusable.
    table.rollback_mmio_map(10, va1);
    assert_eq!(table.live_counts(), (1, 1, 0));
    let (va1_again, _, _) = table.prepare_mmio_map(10, h, 1).unwrap();
    assert_eq!(va1_again, va1);

    // Releasing the device returns both BAR VA ranges for unmapping.
    let (bdf, irqs, mut ranges) = table.release_device(10, h).unwrap();
    assert!(irqs.is_empty());
    ranges.sort_unstable();
    assert_eq!(
        bdf,
        Bdf {
            bus: 0,
            device: 7,
            function: 0,
        }
    );
    assert_eq!(ranges, vec![(va4, 4), (va1, 1)]);
    assert_eq!(table.live_counts(), (0, 0, 0));
}

#[test]
fn dma_allocation_and_crash_close_owner_reclaim_all_resources_for_restart() {
    let mut table = HwTable::new();
    table.register_devices(vec![virtio_blk_device(7, 0x8001_0000)]);

    // Invalid DMA page counts fail cleanly.
    assert_eq!(table.reserve_dma(1, 0), Err(HwError::Size));
    assert_eq!(table.reserve_dma(1, MAX_DMA_PAGES + 1), Err(HwError::Size));

    let h = table
        .find_and_claim(1, VIRTIO_VENDOR_ID, 0x1042, 0)
        .unwrap();
    let (mmio_va, _, mmio_pages) = table.prepare_mmio_map(1, h, 4).unwrap();

    let dma_va1 = table.reserve_dma(1, 4).unwrap();
    assert_eq!(dma_va1, DMA_WINDOW_BASE);
    table.commit_dma(1, dma_va1, 0x120_0000, 4).unwrap();

    let dma_va2 = table.reserve_dma(1, 2).unwrap();
    assert_eq!(dma_va2, DMA_WINDOW_BASE + 4 * PAGE_SIZE);
    table.commit_dma(1, dma_va2, 0x130_0000, 2).unwrap();

    // Overlapping or unaligned DMA commits are rejected.
    assert_eq!(
        table.commit_dma(1, dma_va1 + PAGE_SIZE, 0x140_0000, 1),
        Err(HwError::Address)
    );
    assert_eq!(
        table.commit_dma(1, DMA_WINDOW_BASE + 1, 0x140_0000, 1),
        Err(HwError::Address)
    );
    assert_eq!(table.live_counts(), (1, 1, 2));

    // Owner 1 crashes: close_owner returns every BDF, IRQ teardown, MMIO range, and DMA buffer.
    let (bdfs, irqs, mmio, mut dma) = table.close_owner(1);
    assert!(irqs.is_empty());
    dma.sort_unstable();
    assert_eq!(
        bdfs,
        vec![Bdf {
            bus: 0,
            device: 7,
            function: 0,
        }]
    );
    assert_eq!(mmio, vec![(mmio_va, mmio_pages)]);
    assert_eq!(
        dma,
        vec![(dma_va1, 0x120_0000, 4), (dma_va2, 0x130_0000, 2)]
    );
    assert_eq!(table.live_counts(), (0, 0, 0));

    // Restarted driver (owner 2) cleanly reclaims the exact same PCIe device and windows!
    let h2 = table
        .find_and_claim(2, VIRTIO_VENDOR_ID, 0x1042, 0)
        .unwrap();
    let (mmio_va2, _, _) = table.prepare_mmio_map(2, h2, 4).unwrap();
    assert_eq!(mmio_va2, MMIO_WINDOW_BASE);
    let dma_va_restarted = table.reserve_dma(2, 4).unwrap();
    assert_eq!(dma_va_restarted, DMA_WINDOW_BASE);
    table
        .commit_dma(2, dma_va_restarted, 0x200_0000, 4)
        .unwrap();
    assert_eq!(table.live_counts(), (1, 1, 1));

    let _ = table.close_owner(2);
    assert_eq!(table.live_counts(), (0, 0, 0));
}

#[test]
fn dma_per_owner_quota_is_enforced() {
    let mut table = HwTable::new();
    for i in 0..MAX_DMA_PER_OWNER {
        let va = table.reserve_dma(5, 1).unwrap();
        table
            .commit_dma(5, va, 0x100_0000 + i as u64 * PAGE_SIZE, 1)
            .unwrap();
    }
    assert_eq!(table.reserve_dma(5, 1), Err(HwError::Full));
    // Distinct owner still has its own quota.
    let other_va = table.reserve_dma(6, 1).unwrap();
    assert_eq!(other_va, DMA_WINDOW_BASE);
    table.commit_dma(6, other_va, 0x300_0000, 1).unwrap();

    let (_, _, _, dma5) = table.close_owner(5);
    assert_eq!(dma5.len(), MAX_DMA_PER_OWNER);
    let (_, _, _, dma6) = table.close_owner(6);
    assert_eq!(dma6.len(), 1);
    assert_eq!(table.live_counts(), (0, 0, 0));
}

fn nvme_device(dev: u8, vendor_id: u16, device_id: u16, bar0_phys: u64) -> PciDevice {
    let mut bars = [None; 6];
    bars[0] = Some(Bar {
        index: 0,
        kind: BarKind::Memory64,
        address: bar0_phys,
        size: 0x4000,
        prefetchable: false,
    });
    PciDevice {
        bdf: Bdf {
            bus: 0,
            device: dev,
            function: 0,
        },
        vendor_id,
        device_id,
        subsys_vendor_id: vendor_id,
        subsys_device_id: device_id,
        class: 0x01,
        subclass: 0x08,
        prog_if: 0x02,
        revision: 2,
        header_type: 0,
        interrupt_line: 10,
        interrupt_pin: 1,
        bars,
        virtio_caps: Vec::new(),
        msix: None,
        msi: None,
    }
}

#[test]
fn class_match_claims_nvme_controllers_independent_of_vendor_and_preserves_0xffff_rejection() {
    let mut table = HwTable::new();
    table.register_devices(vec![
        virtio_blk_device(5, 0x8000_0000),
        nvme_device(11, 0x1b36, 0x0010, 0xfe02_0000),
        nvme_device(12, 0x144d, 0xa808, 0xfe03_0000),
    ]);

    // 0xFFFF remains rejected as invalid vendor ID.
    assert_eq!(
        table.find_and_claim(1, 0xffff, 0x0108, 0),
        Err(HwError::NotFound)
    );
    // Unmatched class/subclass returns NotFound.
    assert_eq!(
        table.find_and_claim(1, PCI_MATCH_CLASS, 0x0c03, 0),
        Err(HwError::NotFound)
    );

    // Match NVMe (class=0x01, subclass=0x08) regardless of vendor ID.
    let h0 = table.find_and_claim(1, PCI_MATCH_CLASS, 0x0108, 0).unwrap();
    let info0 = table.device_info(1, h0).unwrap();
    assert_eq!(
        (info0.vendor_id, info0.device_id, info0.device),
        (0x1b36, 0x0010, 11)
    );

    // Double claim via class match or direct vendor/device match returns Busy.
    assert_eq!(
        table.find_and_claim(2, PCI_MATCH_CLASS, 0x0108, 0),
        Err(HwError::Busy)
    );
    assert_eq!(
        table.find_and_claim(2, 0x1b36, 0x0010, 0),
        Err(HwError::Busy)
    );

    // Second NVMe controller at match index 1 is claimed independently.
    let h1 = table.find_and_claim(2, PCI_MATCH_CLASS, 0x0108, 1).unwrap();
    let info1 = table.device_info(2, h1).unwrap();
    assert_eq!(
        (info1.vendor_id, info1.device_id, info1.device),
        (0x144d, 0xa808, 12)
    );
    assert_eq!(
        table.find_and_claim(2, PCI_MATCH_CLASS, 0x0108, 2),
        Err(HwError::NotFound)
    );

    // Release frees both claims cleanly.
    table.release_device(1, h0).unwrap();
    table.release_device(2, h1).unwrap();
    assert_eq!(table.live_counts(), (0, 0, 0));
}

#[test]
fn framebuffer_registration_exclusive_mapping_and_teardown_prevent_leaks() {
    let mut table = HwTable::new();
    assert_eq!(table.framebuffer_info(), None);
    assert_eq!(table.prepare_fb_map(10), Err(HwError::NotFound));

    let desc = FramebufferDesc {
        phys_base: 0xfd00_0000,
        width: 1024,
        height: 768,
        pitch: 1024 * 4,
        bpp: 32,
        red_shift: 16,
        green_shift: 8,
        blue_shift: 0,
        size_bytes: 1024 * 4 * 768,
    };
    table.register_framebuffer(Some(desc));

    let info = table.framebuffer_info().unwrap();
    assert_eq!(info.width, 1024);
    assert_eq!(info.height, 768);
    assert_eq!(info.pitch, 1024 * 4);
    assert_eq!(info.bpp, 32);
    assert_eq!(
        (info.red_shift, info.green_shift, info.blue_shift),
        (16, 8, 0)
    );
    assert_eq!(info.flags, 0);
    assert_eq!(info.size_bytes, 1024 * 4 * 768);

    // Register a PCI device too and verify framebuffer VA avoids existing MMIO BAR ranges.
    table.register_devices(vec![virtio_blk_device(7, 0x8001_0000)]);
    let h = table
        .find_and_claim(10, VIRTIO_VENDOR_ID, 0x1042, 0)
        .unwrap();
    let (bar_va, _, bar_pages) = table.prepare_mmio_map(10, h, 4).unwrap();
    assert_eq!((bar_va, bar_pages), (MMIO_WINDOW_BASE, 4));

    let expected_pages = desc.size_bytes.div_ceil(PAGE_SIZE);
    let (fb_va, fb_phys, fb_pages) = table.prepare_fb_map(10).unwrap();
    assert_eq!(fb_va, MMIO_WINDOW_BASE + 4 * PAGE_SIZE);
    assert_eq!(fb_phys, desc.phys_base);
    assert_eq!(fb_pages, expected_pages);
    assert_eq!(table.live_counts(), (1, 2, 0));

    // Exclusive single owner: second mapping by same or foreign owner returns Busy.
    assert_eq!(table.prepare_fb_map(10), Err(HwError::Busy));
    assert_eq!(table.prepare_fb_map(11), Err(HwError::Busy));

    // Subsequent BAR map for the same owner avoids the active framebuffer VA range.
    let (bar1_va, _, bar1_pages) = table.prepare_mmio_map(10, h, 1).unwrap();
    assert_eq!(bar1_va, fb_va + fb_pages * PAGE_SIZE);
    assert_eq!(bar1_pages, 1);
    assert_eq!(table.live_counts(), (1, 3, 0));

    // Rollback of a foreign owner does nothing; rollback of owner releases the framebuffer.
    table.rollback_fb_map(11, fb_va);
    assert_eq!(table.live_counts(), (1, 3, 0));
    table.rollback_fb_map(10, fb_va);
    assert_eq!(table.live_counts(), (1, 2, 0));

    // Re-map cleanly into the freed gap.
    let (fb_va2, _, fb_pages2) = table.prepare_fb_map(10).unwrap();
    assert_eq!((fb_va2, fb_pages2), (fb_va, expected_pages));
    assert_eq!(table.live_counts(), (1, 3, 0));

    // Closing owner returns both BARs and framebuffer range in mmio_va_pages and zeroes counts.
    let (bdfs, irqs, mut mmio_ranges, dma) = table.close_owner(10);
    assert!(irqs.is_empty());
    mmio_ranges.sort_unstable();
    assert_eq!(bdfs.len(), 1);
    assert!(dma.is_empty());
    assert_eq!(
        mmio_ranges,
        vec![(bar_va, 4), (fb_va2, expected_pages), (bar1_va, 1)]
    );
    assert_eq!(table.live_counts(), (0, 0, 0));

    // Another owner can map the framebuffer after teardown.
    let (new_va, new_phys, new_pages) = table.prepare_fb_map(20).unwrap();
    assert_eq!(
        (new_va, new_phys, new_pages),
        (MMIO_WINDOW_BASE, desc.phys_base, expected_pages)
    );
    assert_eq!(table.live_counts(), (0, 1, 0));
    let (_, _, teardown_mmio, _) = table.close_owner(20);
    assert_eq!(teardown_mmio, vec![(MMIO_WINDOW_BASE, expected_pages)]);
    assert_eq!(table.live_counts(), (0, 0, 0));
}

#[test]
fn msix_irq_bind_ack_rollback_release_and_owner_teardown() {
    use rustic_kernel::hw::{IrqMode, VECTOR_MSIX_BASE};
    use rustic_kernel::pci::MsixCap;

    let mut dev = nvme_device(9, 0x1b36, 0x0010, 0xfe02_0000);
    dev.msix = Some(MsixCap {
        cap_offset: 0x50,
        table_size: 4,
        table_bar: 0,
        table_offset: 0x2000,
        pba_bar: 0,
        pba_offset: 0x3000,
    });
    let mut no_msix = virtio_blk_device(5, 0x8000_0000);
    no_msix.msix = None;

    let mut table = HwTable::new();
    table.register_devices(vec![dev, no_msix]);

    let h_nvme = table
        .find_and_claim(10, PCI_MATCH_CLASS, 0x0108, 0)
        .unwrap();
    let h_blk = table
        .find_and_claim(10, VIRTIO_VENDOR_ID, 0x1042, 0)
        .unwrap();

    // Device without MSI-X returns NotFound; out-of-range entry returns Invalid.
    assert_eq!(table.prepare_irq_bind(10, h_blk, 0), Err(HwError::NotFound));
    assert_eq!(table.prepare_irq_bind(10, h_nvme, 4), Err(HwError::Invalid));
    assert_eq!(table.prepare_irq_bind(99, h_nvme, 0), Err(HwError::Handle));

    let plan0 = table.prepare_irq_bind(10, h_nvme, 0).unwrap();
    assert!(HwTable::is_irq_handle(plan0.irq_handle));
    assert_eq!(
        plan0.mode,
        IrqMode::Msix {
            cap_offset: 0x50,
            entry_phys: 0xfe02_2000
        }
    );
    assert_eq!(plan0.vector, VECTOR_MSIX_BASE);
    assert_eq!(plan0.vector_slot, 0);
    assert_eq!(table.live_counts(), (3, 0, 0));

    // Duplicate bind on same entry is rejected with Busy.
    assert_eq!(table.prepare_irq_bind(10, h_nvme, 0), Err(HwError::Busy));

    // Rollback frees both the domain-4 handle and the IDT vector slot.
    let plan1 = table.prepare_irq_bind(10, h_nvme, 1).unwrap();
    assert_eq!(
        plan1.mode,
        IrqMode::Msix {
            cap_offset: 0x50,
            entry_phys: 0xfe02_2010
        }
    );
    assert_eq!(plan1.vector_slot, 1);
    table.rollback_irq_bind(10, plan1.irq_handle);
    assert_eq!(
        table.resolve_irq(10, plan1.irq_handle),
        Err(HwError::Handle)
    );

    // Re-binding entry 1 reuses freed vector slot 1.
    let plan1_again = table.prepare_irq_bind(10, h_nvme, 1).unwrap();
    assert_eq!(plan1_again.vector_slot, 1);

    // Ack tracks monotonic delta and denies foreign owners.
    assert_eq!(table.resolve_irq(10, plan0.irq_handle), Ok((0, 0)));
    assert_eq!(table.ack_irq(99, plan0.irq_handle, 3), Err(HwError::Handle));
    assert_eq!(table.ack_irq(10, plan0.irq_handle, 3), Ok(3));
    assert_eq!(table.ack_irq(10, plan0.irq_handle, 3), Ok(0));
    assert_eq!(table.ack_irq(10, plan0.irq_handle, 5), Ok(2));
    assert_eq!(table.resolve_irq(10, plan0.irq_handle), Ok((0, 5)));

    // close_owner tears down all IRQ bindings cleanly so live_counts returns to zero.
    let (bdfs, mut irqs, _, _) = table.close_owner(10);
    assert_eq!(bdfs.len(), 2);
    irqs.sort_by_key(|t| t.vector_slot);
    assert_eq!(irqs.len(), 2);
    assert_eq!(irqs[0].cap_offset, 0x50);
    assert!(!irqs[0].is_msi);
    assert_eq!(irqs[0].vector_slot, 0);
    assert_eq!(irqs[1].vector_slot, 1);
    assert_eq!(table.live_counts(), (0, 0, 0));
}
