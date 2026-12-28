// SPDX-License-Identifier: Apache-2.0
mod allocation;
mod device;
pub(super) use allocation::with_free_frames;
mod faults;
mod spaces;
mod splitting;

use super::{Error, Memory, bootstrap, kheap};
use crate::arch::Serial;
use alloc::{boxed::Box, vec::Vec};
use core::fmt::Write;
use rustic_kernel::memory::{FrameError, PAGE_SIZE, VirtualPage};

pub(super) use faults::fault;
const SCRATCH: u64 = 0x4000_0000;
/// The address budget this machine profile replaced. It is a named boundary so
/// the larger-profile evidence states which frames were previously unreachable.
const OLD_ADDRESS_LIMIT: u64 = 1 << 30;
fn page() -> VirtualPage {
    VirtualPage::new(SCRATCH).unwrap()
}

pub(super) fn verify(memory: &mut Memory) {
    let before = memory.physical.frames.free_count();
    let code = memory
        .kernel
        .lookup(&memory.physical, bootstrap::text_start())
        .unwrap();
    assert!(!code.writable && code.executable && !code.user);
    let alias = memory
        .kernel
        .lookup(&memory.physical, memory.layout.hhdm + code.physical)
        .unwrap();
    assert!(!alias.writable && !alias.executable && !alias.user);
    let rodata = memory
        .kernel
        .lookup(&memory.physical, bootstrap::rodata_start())
        .unwrap();
    assert!(!rodata.writable && !rodata.executable && !rodata.user);
    assert!(
        memory
            .kernel
            .lookup(&memory.physical, crate::arch::interrupts::emergency_guard())
            .is_none()
    );
    allocation::pages(memory);
    splitting::verify(memory);
    device::verify(memory);
    spaces::verify(memory);
    allocation::user_rollback(memory);
    verify_kernel_heap(memory);
    let (exhausted, high_frames, highest) = allocation::exhaust(memory);
    assert_eq!(memory.physical.frames.free_count(), before);
    if let Some(mut serial) = Serial::take() {
        let total = memory.physical.frames.total_count();
        let limit = memory.physical.frames.address_limit();
        // The owner sizes both bitmaps from `limit`; one bit per page per array.
        let metadata = limit / rustic_kernel::memory::PAGE_SIZE * 2 / 8;
        let managed_bytes = total as u64 * rustic_kernel::memory::PAGE_SIZE;
        // The count of frames actually taken above the old limit, not a span.
        let high = allocation::high_frames(high_frames, highest, limit);
        let _ = writeln!(
            serial,
            "RUSTIC MEMORY verified=1 page_bytes=4096 limit_bytes={} metadata_bytes={} managed_frames={} table_frames={} free_before={} free_after={} exhausted={} rollback=1 zero_reuse=1 spaces=2 wx=1 aliases=1 guard=1 high_boundary_frame={} high_frame={} high_frames={}",
            limit,
            metadata,
            total,
            total - before,
            before,
            memory.physical.frames.free_count(),
            exhausted,
            OLD_ADDRESS_LIMIT.div_ceil(rustic_kernel::memory::PAGE_SIZE),
            highest / rustic_kernel::memory::PAGE_SIZE,
            high
        );
        let _ = writeln!(
            serial,
            "RUSTIC MEMORY_FRAMES usable_bytes={} managed_bytes={} reserved_bytes={} allocated_frames={} free_frames={}",
            memory.usable,
            managed_bytes,
            memory.usable - managed_bytes,
            total - memory.physical.frames.free_count(),
            memory.physical.frames.free_count()
        );
        serial.flush();
    }
    // Expand the kernel heap after reporting `RUSTIC MEMORY` so the initial
    // frame-budget accounting (`managed_frames - free_before == table_frames`)
    // remains invariant while still exercising real HHDM expansion in ring 0.
    let before_grow = memory.free_frames();
    let stats_before = memory.kernel_heap_stats();
    assert_eq!(
        memory.grow_kernel_heap(16).unwrap(),
        16 * PAGE_SIZE as usize
    );
    assert_eq!(memory.free_frames(), before_grow - 16);
    let stats_after = memory.kernel_heap_stats();
    assert_eq!(stats_after.regions, stats_before.regions + 1);
    assert_eq!(
        stats_after.capacity,
        stats_before.capacity + 16 * PAGE_SIZE as usize
    );
}

fn verify_kernel_heap(memory: &mut Memory) {
    let frames_before = memory.free_frames();
    let before = memory.kernel_heap_stats();
    assert_eq!(before.capacity, kheap::BOOTSTRAP_BYTES);
    let invalid = Err(Error::Frames(FrameError::InvalidRange));
    assert_eq!(memory.grow_kernel_heap(0), invalid);
    assert_eq!(memory.grow_kernel_heap(usize::MAX), invalid);
    {
        let mut values = Vec::with_capacity(1024);
        for index in 0u64..1024 {
            values.push(index.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        }
        let boxed = Box::new([0x5au8; 512]);
        assert!(memory.kernel_heap_stats().used > before.used);
        assert!(
            values
                .iter()
                .enumerate()
                .all(|(i, v)| *v == (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15))
        );
        assert!(boxed.iter().all(|b| *b == 0x5a));
    }
    let after = memory.kernel_heap_stats();
    assert_eq!(after.allocations, before.allocations);
    assert_eq!(after.used, before.used);
    assert_eq!(memory.free_frames(), frames_before);
}

fn read(address: u64) -> u64 {
    let value: u64;
    // SAFETY: Fixture supplies a live mapped page and keeps its space active. Raw
    // asm deliberately avoids creating Rust references across address-space switches.
    unsafe {
        core::arch::asm!("mov {}, qword ptr [{}]", out(reg) value, in(reg) address, options(nostack, readonly, preserves_flags));
    }
    value
}

fn write(address: u64, value: u64) {
    // SAFETY: Fixture owns a mapped writable page; no Rust references alias its data.
    unsafe {
        core::arch::asm!("mov qword ptr [{}], {}", in(reg) address, in(reg) value, options(nostack, preserves_flags));
    }
}
