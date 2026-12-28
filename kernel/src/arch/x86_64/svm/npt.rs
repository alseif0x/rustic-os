// SPDX-License-Identifier: Apache-2.0
//! 4-level 48-bit AMD Nested Page Table (`NPT`) walker and frame tracker (`M78`).

use alloc::vec::Vec;
use rustic_abi::vm::{EPT_READ, EPT_WRITE};
use rustic_kernel::{
    memory::PAGE_SIZE,
    vm::{
        EPT_ADDR_MASK, ept_indices,
        svm::{NPT_PRESENT, NPT_PWT, encode_npt_leaf_entry, encode_npt_table_entry},
    },
};

use crate::arch::memory::Memory;

/// 4 KiB NPT leaf PAT selector bit (`1 << 7`); combined with `NPT_PWT` this indexes
/// host `IA32_PAT` entry 5 (`0x01` = Write-Combining per `arch::memory::cpu::PAT_LAYOUT`).
const NPT_PAT: u64 = 1 << 7;

fn read_npt_entry(hhdm: u64, table_phys: u64, index: usize) -> u64 {
    debug_assert!(index < 512 && table_phys.is_multiple_of(PAGE_SIZE));
    // SAFETY: `table_phys` is a kernel-owned zero-initialized 4 KiB NPT table frame
    // mapped in HHDM; caller exclusively owns the VM's NPT hierarchy.
    unsafe {
        ((hhdm + table_phys) as *const u64)
            .add(index)
            .read_volatile()
    }
}

fn write_npt_entry(hhdm: u64, table_phys: u64, index: usize, value: u64) {
    debug_assert!(index < 512 && table_phys.is_multiple_of(PAGE_SIZE));
    // SAFETY: `table_phys` is a kernel-owned 4 KiB NPT table frame mapped in HHDM;
    // caller exclusively owns the VM's NPT hierarchy before executing `VMRUN`.
    unsafe {
        ((hhdm + table_phys) as *mut u64)
            .add(index)
            .write_volatile(value);
    }
}

fn walk_or_alloc_pt(
    memory: &mut Memory,
    npt_root_phys: u64,
    table_frames: &mut Vec<u64>,
    gpa: u64,
) -> Result<(u64, usize), ()> {
    let hhdm = memory.hhdm();
    let indices = ept_indices(gpa);
    let mut table_phys = npt_root_phys;

    for &idx in &indices[..3] {
        let entry = read_npt_entry(hhdm, table_phys, idx);
        if (entry & NPT_PRESENT) == 0 {
            let child_phys = memory.alloc_zeroed_frame().map_err(|_| ())?;
            table_frames.push(child_phys);
            write_npt_entry(hhdm, table_phys, idx, encode_npt_table_entry(child_phys));
            table_phys = child_phys;
        } else {
            table_phys = entry & EPT_ADDR_MASK;
        }
    }

    Ok((table_phys, indices[3]))
}

/// Maps `[gpa_base, gpa_base + host_frames.len() * 4096)` as Write-Back guest RAM into
/// the 4-level AMD NPT rooted at `npt_root_phys`, tracking every allocated intermediate
/// page-table frame inside `table_frames`.
///
/// Atomic on OOM: any intermediate NPT table frames already allocated remain recorded in
/// `table_frames` so `VM_DESTROY` / `close_owner` reclaims 100% of them with zero leaks.
pub(crate) fn map_npt_pages(
    memory: &mut Memory,
    npt_root_phys: u64,
    table_frames: &mut Vec<u64>,
    gpa_base: u64,
    host_frames: &[u64],
    rights: u64,
) -> Result<(), ()> {
    let hhdm = memory.hhdm();
    for (page_idx, &host_phys) in host_frames.iter().enumerate() {
        let off = (page_idx as u64).checked_mul(PAGE_SIZE).ok_or(())?;
        let gpa = gpa_base.checked_add(off).ok_or(())?;
        let (pt_phys, pt_idx) = walk_or_alloc_pt(memory, npt_root_phys, table_frames, gpa)?;
        let leaf = encode_npt_leaf_entry(host_phys, rights, false);
        write_npt_entry(hhdm, pt_phys, pt_idx, leaf);
    }
    Ok(())
}

/// Maps `pages` contiguous 4 KiB MMIO frames starting at `host_phys_base` into the
/// 4-level AMD NPT at `gpa_base` as Read+Write non-executable entries: Write-Combining
/// (`PAT | PWT`) when `prefetchable` is true, or strictly Uncacheable (`PCD | PWT`) when
/// `prefetchable` is false. Records every newly allocated intermediate frame in `table_frames`.
pub(crate) fn map_npt_mmio_pages(
    memory: &mut Memory,
    npt_root_phys: u64,
    table_frames: &mut Vec<u64>,
    gpa_base: u64,
    host_phys_base: u64,
    pages: u64,
    prefetchable: bool,
) -> Result<(), ()> {
    let hhdm = memory.hhdm();
    for page_idx in 0..pages {
        let off = page_idx.checked_mul(PAGE_SIZE).ok_or(())?;
        let gpa = gpa_base.checked_add(off).ok_or(())?;
        let host_phys = host_phys_base.checked_add(off).ok_or(())?;
        let (pt_phys, pt_idx) = walk_or_alloc_pt(memory, npt_root_phys, table_frames, gpa)?;
        let leaf = if prefetchable {
            encode_npt_leaf_entry(host_phys, EPT_READ | EPT_WRITE, false) | NPT_PAT | NPT_PWT
        } else {
            encode_npt_leaf_entry(host_phys, EPT_READ | EPT_WRITE, true)
        };
        write_npt_entry(hhdm, pt_phys, pt_idx, leaf);
    }
    Ok(())
}
