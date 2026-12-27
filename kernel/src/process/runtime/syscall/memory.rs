// SPDX-License-Identifier: Apache-2.0
//! Dynamic heap calls. The process record decides the range, the architecture
//! layer only executes it; a mapping failure gives the reservation back.
use super::{Action, Process};
use crate::arch::memory::Memory;
// Qualified on purpose: the `WINDOW_BASE` and `WINDOW_PAGES` query selectors
// carry the same names as the kernel heap policy values they select.
use rustic_abi::memory as abi;
use rustic_abi::runtime::Error;
use rustic_kernel::{
    memory::{
        PAGE_SIZE,
        vmo::{MemoryQuotas, VmoTable},
    },
    process::heap,
};

pub(in super::super) fn dispatch(
    number: u64,
    process: &mut Process,
    owner: u64,
    vmos: &VmoTable,
    memory: &mut Memory,
) -> Action {
    let [first, second, third] = process.frame.arguments();
    let result = match number {
        abi::MAP => map(process, owner, vmos, memory, first, second, third),
        abi::UNMAP => unmap(process, memory, first, second, third),
        abi::QUERY => query(process, memory, first),
        abi::PROTECT => protect(process, memory, first, second, third),
        _ => Err(Error::Invalid),
    };
    Action::Return(result.unwrap_or_else(Error::code))
}

/// Region failures keep their meaning in the shared native error encoding.
fn classify(error: heap::Error) -> Error {
    match error {
        heap::Error::Size => Error::Size,
        heap::Error::Address => Error::Address,
        heap::Error::Invalid => Error::Invalid,
        heap::Error::Full => Error::Full,
    }
}

fn map(
    process: &mut Process,
    owner: u64,
    vmos: &VmoTable,
    memory: &mut Memory,
    address: u64,
    pages: u64,
    flags: u64,
) -> Result<u64, Error> {
    if !abi::flags_valid(flags) {
        return Err(Error::Invalid);
    }
    let usable_bytes = memory.usable_bytes();
    let quotas = MemoryQuotas::for_ram_bytes(usable_bytes);
    let heap_page_limit = heap::process_pages_for_ram(usable_bytes);
    let combined = process
        .heap
        .used()
        .checked_add(pages)
        .and_then(|n| n.checked_add(vmos.owner_vmo_pages(owner)))
        .ok_or(Error::Full)?;
    if combined > quotas.max_proc_memory_pages {
        return Err(Error::Full);
    }
    let requested = (address != 0).then_some(address);
    let base = process
        .heap
        .reserve_with_limit(requested, pages, heap_page_limit)
        .map_err(classify)?;
    match memory.map_user_pages(&mut process.space, base, pages, flags & abi::WRITE != 0) {
        Ok(()) => Ok(base),
        Err(_) => {
            // Frames ran out: nothing stays mapped and nothing stays accounted.
            process
                .heap
                .release(base, pages)
                .expect("release the reservation of this call");
            Err(Error::Full)
        }
    }
}

fn unmap(
    process: &mut Process,
    memory: &mut Memory,
    address: u64,
    pages: u64,
    reserved: u64,
) -> Result<u64, Error> {
    if reserved != 0 {
        return Err(Error::Invalid);
    }
    // The region rejects a partial range before any page is released.
    process.heap.release(address, pages).map_err(classify)?;
    memory
        .unmap_user_pages(&mut process.space, address, pages)
        .expect("the region tracks exactly the mapped heap pages");
    Ok(0)
}

/// Update hardware PTE `W^X` permissions on a strictly owned heap page range
/// (`READ`, `WRITE`, or `EXEC`), or lock the process's `PT_GNU_RELRO` range read-only (`READ`).
fn protect(
    process: &mut Process,
    memory: &mut Memory,
    address: u64,
    pages: u64,
    flags: u64,
) -> Result<u64, Error> {
    if !abi::protect_flags_valid(flags) {
        return Err(Error::Invalid);
    }
    if pages == 0 {
        return Err(Error::Size);
    }
    let byte_len = pages.checked_mul(PAGE_SIZE).ok_or(Error::Address)?;
    let end = address.checked_add(byte_len).ok_or(Error::Address)?;
    if !address.is_multiple_of(PAGE_SIZE) {
        return Err(Error::Address);
    }

    // Permit dynamic linker (`ld-rustic`) to lock the main executable's `PT_GNU_RELRO`
    // pages hardware read-only (`READ` only; `WRITE` and `EXEC` remain forbidden).
    if flags == abi::READ
        && let Some((r_base, r_pages)) = process.relro_range
    {
        let r_end = r_pages
            .checked_mul(PAGE_SIZE)
            .and_then(|len| r_base.checked_add(len));
        if r_end.is_some_and(|relro_end| address >= r_base && end <= relro_end) {
            memory
                .protect_user_pages(&mut process.space, address, pages, false)
                .map_err(|_| Error::Invalid)?;
            return Ok(0);
        }
    }

    let heap_page_limit = heap::process_pages_for_ram(memory.usable_bytes());
    if pages > heap_page_limit {
        return Err(Error::Size);
    }
    if address < heap::WINDOW_BASE || end > heap::WINDOW_END {
        return Err(Error::Address);
    }
    if !process.heap.owns(address, pages) {
        return Err(Error::Invalid);
    }
    let writable = flags == abi::WRITE;
    let executable = flags == abi::EXEC;
    memory
        .protect_user_pages_wx(&mut process.space, address, pages, writable, executable)
        .map_err(|_| Error::Invalid)?;
    Ok(0)
}

/// Window and limits are policy the guest reads instead of assuming.
fn query(process: &Process, memory: &Memory, selector: u64) -> Result<u64, Error> {
    match selector {
        abi::MAPPED_PAGES => Ok(process.heap.used()),
        abi::PAGE_LIMIT => Ok(heap::process_pages_for_ram(memory.usable_bytes())),
        abi::WINDOW_BASE => Ok(heap::WINDOW_BASE),
        abi::WINDOW_PAGES => Ok(heap::WINDOW_PAGES),
        _ => Err(Error::Invalid),
    }
}
