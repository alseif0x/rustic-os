// SPDX-License-Identifier: Apache-2.0
//! 4-level 48-bit Intel Extended Page Table (EPT) walker and frame tracker (`M71`).

use alloc::vec::Vec;
use rustic_abi::vm::{EPT_READ, EPT_WRITE};
use rustic_kernel::{
    memory::PAGE_SIZE,
    vm::{
        EPT_ADDR_MASK, EPT_MEMTYPE_UC, EPT_MEMTYPE_WB, EPT_MEMTYPE_WC, VmTable,
        encode_ept_leaf_memtype, encode_ept_table_entry, ept_indices,
    },
};

use crate::arch::memory::Memory;

/// Flushes a 4 KiB EPT table frame to RAM so non-coherent Intel VT-d hardware (`ECAP.C = 0`)
/// sharing `ept_root_phys` never observes stale pre-zero cache contents.
pub(crate) fn flush_ept_frame(hhdm: u64, frame_phys: u64) {
    debug_assert!(frame_phys.is_multiple_of(PAGE_SIZE));
    super::super::cache::flush_range(hhdm + frame_phys, PAGE_SIZE);
}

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
    // Non-coherent Intel VT-d hardware (`ECAP.C = 0`) sharing `ept_root_phys` does not
    // snoop CPU caches, so every updated EPT entry must be flushed to RAM immediately.
    super::super::cache::flush_range(hhdm + table_phys + (index * 8) as u64, 8);
}

/// Ensures EPT PML4 entry 0 (covering GPAs `0..512 GiB`) points to a flushed zeroed PDPT
/// frame so 3-level (39-bit) Intel VT-d can attach a PCIe device before the first `VM_MAP_EPT`.
pub(crate) fn ensure_pdpt0(
    memory: &mut Memory,
    ept_root_phys: u64,
    ept_table_frames: &mut Vec<u64>,
) -> Result<(), ()> {
    let hhdm = memory.hhdm();
    let entry = read_ept_entry(hhdm, ept_root_phys, 0);
    if entry & 0x7 == 0 {
        let child_phys = memory.alloc_zeroed_frame().map_err(|_| ())?;
        flush_ept_frame(hhdm, child_phys);
        ept_table_frames.push(child_phys);
        write_ept_entry(hhdm, ept_root_phys, 0, encode_ept_table_entry(child_phys));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn map_one_ept_page(
    memory: &mut Memory,
    ept_root_phys: u64,
    ept_table_frames: &mut Vec<u64>,
    gpa: u64,
    host_phys: u64,
    rights: u64,
    memtype: u64,
) -> Result<(), ()> {
    let hhdm = memory.hhdm();
    let indices = ept_indices(gpa);
    let mut table_phys = ept_root_phys;

    for &idx in &indices[..3] {
        let entry = read_ept_entry(hhdm, table_phys, idx);
        if entry & 0x7 == 0 {
            let child_phys = memory.alloc_zeroed_frame().map_err(|_| ())?;
            flush_ept_frame(hhdm, child_phys);
            ept_table_frames.push(child_phys);
            write_ept_entry(hhdm, table_phys, idx, encode_ept_table_entry(child_phys));
            table_phys = child_phys;
        } else {
            table_phys = entry & EPT_ADDR_MASK;
        }
    }

    let leaf = encode_ept_leaf_memtype(host_phys, rights, memtype);
    write_ept_entry(hhdm, table_phys, indices[3], leaf);
    Ok(())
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
    let memtype = if use_wb {
        EPT_MEMTYPE_WB
    } else {
        EPT_MEMTYPE_UC
    };
    for (page_idx, &host_phys) in host_frames.iter().enumerate() {
        let gpa = gpa_base + (page_idx as u64) * PAGE_SIZE;
        map_one_ept_page(
            memory,
            ept_root_phys,
            ept_table_frames,
            gpa,
            host_phys,
            rights,
            memtype,
        )?;
    }
    Ok(())
}

/// Maps contiguous MMIO physical frames `[host_phys_base, host_phys_base + pages * 4096)`
/// into the 4-level EPT at `gpa_base` as Write-Combining (`WC`) when `prefetchable` is true
/// or strictly Uncacheable (`UC`) when `prefetchable` is false, Read+Write non-executable.
pub(crate) fn map_ept_mmio_pages(
    memory: &mut Memory,
    ept_root_phys: u64,
    ept_table_frames: &mut Vec<u64>,
    gpa_base: u64,
    host_phys_base: u64,
    pages: u64,
    prefetchable: bool,
) -> Result<(), ()> {
    if !host_phys_base.is_multiple_of(PAGE_SIZE)
        || VmTable::validate_guest_range(gpa_base, pages).is_err()
    {
        return Err(());
    }
    let byte_len = pages.checked_mul(PAGE_SIZE).ok_or(())?;
    host_phys_base.checked_add(byte_len).ok_or(())?;
    let rights = EPT_READ | EPT_WRITE;
    let memtype = if prefetchable {
        EPT_MEMTYPE_WC
    } else {
        EPT_MEMTYPE_UC
    };
    for page_idx in 0..pages {
        let offset = page_idx * PAGE_SIZE;
        let gpa = gpa_base + offset;
        let host_phys = host_phys_base + offset;
        map_one_ept_page(
            memory,
            ept_root_phys,
            ept_table_frames,
            gpa,
            host_phys,
            rights,
            memtype,
        )?;
    }
    Ok(())
}
