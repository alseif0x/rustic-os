// SPDX-License-Identifier: Apache-2.0
//! Cache attributes of device mappings: registers stay uncached, only framebuffers combine writes.
use super::super::{
    cpu,
    mmio::KERNEL_MMIO_SCRATCH,
    tables::{
        self, ADDRESS, DeviceCaching, HUGE, NX, PAGE_SIZE_2M, PAGES_PER_2M, PAT_2M, PAT_4K, PCD,
        PRESENT, PWT, USER, WRITE,
    },
};
use super::Memory;
use rustic_kernel::memory::PAGE_SIZE;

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
    verify_user_framebuffer_2m_huge_pages(memory);
    assert_eq!(memory.physical.frames.free_count(), before);
}

fn verify_user_framebuffer_2m_huge_pages(memory: &mut Memory) {
    let mut space = memory.create_user().unwrap();
    // 1 head 4 KiB page + 1 aligned 2 MiB WC huge page (512 pages) + 2 tail 4 KiB pages.
    let va_base = 0x4020_0000 - PAGE_SIZE;
    let phys_base = 0x8020_0000 - PAGE_SIZE;
    let total_pages = 1 + PAGES_PER_2M + 2;
    memory
        .map_user_framebuffer(&mut space, va_base, phys_base, total_pages)
        .unwrap();

    // Verify 4 KiB head, 2 MiB huge middle (start + end), and 4 KiB tail resolve identically.
    let head_map = space.inner.lookup(&memory.physical, va_base).unwrap();
    assert_eq!(head_map.physical, phys_base);
    assert!(head_map.user && head_map.writable && !head_map.executable);

    let huge_va = va_base + PAGE_SIZE;
    let huge_phys = phys_base + PAGE_SIZE;
    assert!(huge_va.is_multiple_of(PAGE_SIZE_2M) && huge_phys.is_multiple_of(PAGE_SIZE_2M));
    let mid_map = space
        .inner
        .lookup(&memory.physical, huge_va + 0x12_3000)
        .unwrap();
    assert_eq!(mid_map.physical, huge_phys + 0x12_3000);
    assert!(mid_map.user && mid_map.writable && !mid_map.executable);

    // Inspect the actual PD entry to prove a 2 MiB WC huge page (HUGE | PAT_2M | PWT) was installed.
    let pdpt = memory
        .physical
        .read(space.root(), tables::index(huge_va, 4))
        & ADDRESS;
    let pd = memory.physical.read(pdpt, tables::index(huge_va, 3)) & ADDRESS;
    let pde = memory.physical.read(pd, tables::index(huge_va, 2));
    assert_ne!(pde & PRESENT, 0);
    assert_ne!(pde & HUGE, 0);
    assert_ne!(pde & USER, 0);
    assert_ne!(pde & WRITE, 0);
    assert_ne!(pde & NX, 0);
    assert_eq!(pde & (PAT_2M | PCD | PWT), PAT_2M | PWT);
    assert_eq!(pde & ADDRESS & !(PAGE_SIZE_2M - 1), huge_phys);

    let tail_va = huge_va + PAGE_SIZE_2M + PAGE_SIZE;
    let tail_map = space.inner.lookup(&memory.physical, tail_va).unwrap();
    assert_eq!(tail_map.physical, huge_phys + PAGE_SIZE_2M + PAGE_SIZE);

    // Unmapping mixed 4 KiB + 2 MiB + 4 KiB range must succeed without walking a nonexistent PT.
    memory
        .unmap_user_mmio(&mut space, va_base, total_pages)
        .unwrap();
    assert!(space.inner.lookup(&memory.physical, va_base).is_none());
    assert!(space.inner.lookup(&memory.physical, huge_va).is_none());
    assert!(space.inner.lookup(&memory.physical, tail_va).is_none());

    // Verify clean `destroy_user` even if a 2 MiB WC framebuffer mapping was not manually unmapped.
    memory
        .map_user_framebuffer(&mut space, huge_va, huge_phys, PAGES_PER_2M)
        .unwrap();
    memory.destroy_user(&mut space).unwrap();
}
