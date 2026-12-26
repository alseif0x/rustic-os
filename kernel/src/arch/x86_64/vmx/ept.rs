// SPDX-License-Identifier: Apache-2.0
//! 4-level 48-bit Intel Extended Page Table (EPT) walker and frame tracker (`M71`).

use alloc::vec::Vec;
use rustic_kernel::{
    memory::PAGE_SIZE,
    vm::{EPT_ADDR_MASK, encode_ept_leaf_entry, encode_ept_table_entry, ept_indices},
};

use crate::arch::memory::Memory;

fn read_ept_entry(hhdm: u64, table_phys: u64, index: usize) -> u64 {
    debug_assert!(index < 512 && table_phys.is_multiple_of(PAGE_SIZE));
    // SAFETY: `table_phys` is a kernel-owned zero-initialized 4 KiB EPT table frame
    // mapped in HHDM; caller exclusively owns the VM's EPT hierarchy.
    unsafe {
        ((hhdm + table_phys) as *const u64)
            .add(index)
            .read_volatile()
    }
}

fn write_ept_entry(hhdm: u64, table_phys: u64, index: usize, value: u64) {
    debug_assert!(index < 512 && table_phys.is_multiple_of(PAGE_SIZE));
    // SAFETY: `table_phys` is a kernel-owned 4 KiB EPT table frame mapped in HHDM;
    // caller exclusively owns the VM's EPT hierarchy before executing `VMLAUNCH`/`INVEPT`.
    unsafe {
        ((hhdm + table_phys) as *mut u64)
            .add(index)
            .write_volatile(value);
    }
}

/// Maps `[gpa_base, gpa_base + host_frames.len() * 4096)` into the 4-level EPT rooted at
/// `ept_root_phys`, recording every newly allocated intermediate EPT frame in `ept_table_frames`.
///
/// Atomic on OOM: if intermediate EPT table allocation fails mid-range, newly allocated table
/// frames are retained in `ept_table_frames` so `VM_DESTROY` / `close_owner` frees 100% of them.
pub(crate) fn map_ept_pages(
    memory: &mut Memory,
    ept_root_phys: u64,
    ept_table_frames: &mut Vec<u64>,
    gpa_base: u64,
    host_frames: &[u64],
    rights: u64,
    use_wb: bool,
) -> Result<(), ()> {
    let hhdm = memory.hhdm();
    for (page_idx, &host_phys) in host_frames.iter().enumerate() {
        let gpa = gpa_base + (page_idx as u64) * PAGE_SIZE;
        let indices = ept_indices(gpa);
        let mut table_phys = ept_root_phys;

        for &idx in &indices[..3] {
            let entry = read_ept_entry(hhdm, table_phys, idx);
            if entry & 0x7 == 0 {
                let child_phys = memory.alloc_zeroed_frame().map_err(|_| ())?;
                ept_table_frames.push(child_phys);
                write_ept_entry(hhdm, table_phys, idx, encode_ept_table_entry(child_phys));
                table_phys = child_phys;
            } else {
                table_phys = entry & EPT_ADDR_MASK;
            }
        }

        let leaf = encode_ept_leaf_entry(host_phys, rights, use_wb);
        write_ept_entry(hhdm, table_phys, indices[3], leaf);
    }
    Ok(())
}
