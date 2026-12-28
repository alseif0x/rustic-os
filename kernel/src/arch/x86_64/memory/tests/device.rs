// SPDX-License-Identifier: Apache-2.0
//! Cache attributes of device mappings: registers stay uncached, only framebuffers combine writes.
use super::super::{
    cpu,
    mmio::KERNEL_MMIO_SCRATCH,
    tables::{self, ADDRESS, DeviceCaching, NX, PAT_4K, PCD, PWT},
};
use super::Memory;

/// Outside managed RAM on every profile; mapped but never accessed.
const DEVICE: u64 = 0xfee0_0000;

pub(super) fn verify(memory: &mut Memory) {
    assert!(cpu::pat_programmed(), "BSP PAT layout");
    let before = memory.physical.frames.free_count();
    let selector = PAT_4K | PCD | PWT;
    for (caching, expected) in [
        (DeviceCaching::Uncached, PCD | PWT),
        (DeviceCaching::WriteCombining, PAT_4K | PWT),
    ] {
        let physical = &mut memory.physical;
        memory
            .kernel
            .map_mmio_page(physical, KERNEL_MMIO_SCRATCH, DEVICE, false, caching)
            .unwrap();
        let mut table = memory.kernel.root();
        for level in (2..=4).rev() {
            table = physical.read(table, tables::index(KERNEL_MMIO_SCRATCH, level)) & ADDRESS;
        }
        let leaf = physical.read(table, tables::index(KERNEL_MMIO_SCRATCH, 1));
        assert_eq!(leaf & ADDRESS, DEVICE);
        assert_eq!(leaf & selector, expected);
        assert_ne!(leaf & NX, 0);
        memory
            .kernel
            .unmap_address_keep_frame(physical, KERNEL_MMIO_SCRATCH)
            .unwrap();
    }
    assert_eq!(memory.physical.frames.free_count(), before);
}
