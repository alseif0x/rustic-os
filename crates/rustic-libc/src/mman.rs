// SPDX-License-Identifier: Apache-2.0
//! Strict `W^X`-enforcing anonymous and file-backed `MAP_PRIVATE` `mmap` / `munmap` /
//! hardware-PTE `mprotect` shim.
//!
//! - On RusticOS guest targets (`x86_64-unknown-none`), backs mappings directly on kernel
//!   `MEMORY_MAP (21)` / `MEMORY_UNMAP (22)` / `MEMORY_PROTECT (58)` via `rustic_sdk::memory::raw`.
//! - On host unit tests, backs mappings on page-aligned heap buffers so identical `W^X`,
//!   file-backed `MAP_PRIVATE`, and region-tracking invariants are exercised on every `cargo test`.
//! - `PROT_WRITE | PROT_EXEC` and `PROT_EXEC` are ALWAYS unconditionally rejected with `EACCES`.

use crate::{EACCES, EBADF, EINVAL, ENOMEM, c_int, c_void, off_t, set_errno, size_t};
use core::ptr;
use rustic_std::sync::Mutex;

pub const PROT_NONE: c_int = 0x0;
pub const PROT_READ: c_int = 0x1;
pub const PROT_WRITE: c_int = 0x2;
pub const PROT_EXEC: c_int = 0x4;

pub const MAP_PRIVATE: c_int = 0x02;
pub const MAP_ANONYMOUS: c_int = 0x20;
pub const MAP_FAILED: *mut c_void = usize::MAX as *mut c_void;

const PAGE_SIZE: usize = 4096;
const MAX_MAPPINGS: usize = 64;

#[derive(Clone, Copy)]
struct Mapping {
    addr: usize,
    pages: usize,
    prot: c_int,
}

static MAPPINGS: Mutex<[Option<Mapping>; MAX_MAPPINGS]> = Mutex::new([None; MAX_MAPPINGS]);

const fn prot_valid(prot: c_int) -> bool {
    let known = PROT_READ | PROT_WRITE | PROT_EXEC;
    (prot & !known) == 0
}

const fn violates_wx(prot: c_int) -> bool {
    (prot & PROT_WRITE) != 0 && (prot & PROT_EXEC) != 0
}

/// Maps `len` bytes of zeroed anonymous or file-backed `MAP_PRIVATE` memory, strictly
/// enforcing `W^X` (`PROT_WRITE | PROT_EXEC` and `PROT_EXEC` are unconditionally refused
/// with `EACCES`).
pub fn rustic_mmap(
    _addr: *mut c_void,
    len: size_t,
    prot: c_int,
    flags: c_int,
    fd: c_int,
    offset: off_t,
) -> *mut c_void {
    if len == 0 || !prot_valid(prot) {
        set_errno(EINVAL);
        return MAP_FAILED;
    }
    // Enforce kernel W^X invariant: writable + executable and executable mappings denied.
    if violates_wx(prot) || (prot & PROT_EXEC) != 0 {
        set_errno(EACCES);
        return MAP_FAILED;
    }
    if (flags & MAP_PRIVATE) == 0 {
        set_errno(EINVAL);
        return MAP_FAILED;
    }

    let is_anon = (flags & MAP_ANONYMOUS) != 0;
    if is_anon {
        if fd != -1 || offset != 0 {
            set_errno(EINVAL);
            return MAP_FAILED;
        }
    } else {
        if fd < 0 {
            set_errno(EBADF);
            return MAP_FAILED;
        }
        let Ok(off_usize) = usize::try_from(offset) else {
            set_errno(EINVAL);
            return MAP_FAILED;
        };
        if !off_usize.is_multiple_of(PAGE_SIZE) {
            set_errno(EINVAL);
            return MAP_FAILED;
        }
    }

    let pages = len.div_ceil(PAGE_SIZE);
    let Some(total_bytes) = pages.checked_mul(PAGE_SIZE) else {
        set_errno(ENOMEM);
        return MAP_FAILED;
    };

    let writable = (prot & PROT_WRITE) != 0;
    let mapped_addr = if is_anon {
        match alloc_pages(pages, writable) {
            Ok(addr) => addr,
            Err(err) => {
                set_errno(err);
                return MAP_FAILED;
            }
        }
    } else {
        let addr = match alloc_pages(pages, true) {
            Ok(addr) => addr,
            Err(err) => {
                set_errno(err);
                return MAP_FAILED;
            }
        };
        // SAFETY: `addr` owns `total_bytes >= len` freshly mapped writable bytes with no aliases.
        let dst = unsafe { core::slice::from_raw_parts_mut(addr as *mut u8, len) };
        let read_bytes = match crate::posix::read_fd_at(fd, offset as u64, dst) {
            Ok(n) => n,
            Err(err) => {
                free_pages(addr, pages);
                set_errno(err);
                return MAP_FAILED;
            }
        };
        // SAFETY: `addr` owns `total_bytes = pages * PAGE_SIZE` writable bytes with no aliases.
        let full = unsafe { core::slice::from_raw_parts_mut(addr as *mut u8, total_bytes) };
        if read_bytes < total_bytes {
            full[read_bytes..].fill(0);
        }
        if !writable && let Err(err) = protect_pages(addr, pages, false) {
            free_pages(addr, pages);
            set_errno(err);
            return MAP_FAILED;
        }
        addr
    };

    let mut table = MAPPINGS.lock();
    let Some(slot) = table.iter().position(Option::is_none) else {
        drop(table);
        free_pages(mapped_addr, pages);
        set_errno(ENOMEM);
        return MAP_FAILED;
    };
    table[slot] = Some(Mapping {
        addr: mapped_addr,
        pages,
        prot,
    });
    mapped_addr as *mut c_void
}

/// Unmaps a mapping previously returned by [`rustic_mmap`].
///
/// # Safety
/// `addr` must point to an active mapping returned by [`rustic_mmap`] not currently in use.
pub unsafe fn rustic_munmap(addr: *mut c_void, len: size_t) -> c_int {
    if addr.is_null() || len == 0 {
        set_errno(EINVAL);
        return -1;
    }
    let target = addr as usize;
    let pages = len.div_ceil(PAGE_SIZE);
    let mut table = MAPPINGS.lock();
    let Some(pos) = table
        .iter()
        .position(|slot| slot.is_some_and(|m| m.addr == target && m.pages == pages))
    else {
        set_errno(EINVAL);
        return -1;
    };
    let entry = table[pos].take().expect("matched mapping slot");
    drop(table);
    free_pages(entry.addr, entry.pages);
    0
}

/// Updates hardware PTE and tracked protection on an active mapping, strictly rejecting `W^X`.
///
/// # Safety
/// `addr` must point to an active mapping (or page-aligned sub-range) returned by [`rustic_mmap`].
pub unsafe fn rustic_mprotect(addr: *mut c_void, len: size_t, prot: c_int) -> c_int {
    if addr.is_null() || len == 0 || !prot_valid(prot) {
        set_errno(EINVAL);
        return -1;
    }
    if violates_wx(prot) || (prot & PROT_EXEC) != 0 {
        set_errno(EACCES);
        return -1;
    }
    let target = addr as usize;
    if !target.is_multiple_of(PAGE_SIZE) {
        set_errno(EINVAL);
        return -1;
    }
    let pages = len.div_ceil(PAGE_SIZE);
    let Some(req_bytes) = pages.checked_mul(PAGE_SIZE) else {
        set_errno(EINVAL);
        return -1;
    };
    let Some(req_end) = target.checked_add(req_bytes) else {
        set_errno(EINVAL);
        return -1;
    };
    let mut table = MAPPINGS.lock();
    let Some(entry) = table.iter_mut().flatten().find(|m| {
        m.pages
            .checked_mul(PAGE_SIZE)
            .and_then(|bytes| m.addr.checked_add(bytes))
            .is_some_and(|end| target >= m.addr && req_end <= end)
    }) else {
        set_errno(EINVAL);
        return -1;
    };
    let writable = (prot & PROT_WRITE) != 0;
    if let Err(err) = protect_pages(target, pages, writable) {
        set_errno(err);
        return -1;
    }
    if entry.addr == target && entry.pages == pages {
        entry.prot = prot;
    }
    0
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn alloc_pages(pages: usize, writable: bool) -> Result<usize, c_int> {
    let base = rustic_sdk::memory::raw::map(None, pages as u64, writable).map_err(|_| ENOMEM)?;
    Ok(base as usize)
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn free_pages(addr: usize, pages: usize) {
    let _ = rustic_sdk::memory::raw::unmap(addr as u64, pages as u64);
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn protect_pages(addr: usize, pages: usize, writable: bool) -> Result<(), c_int> {
    rustic_sdk::memory::raw::protect(addr as u64, pages as u64, writable).map_err(|err| match err {
        rustic_sdk::abi::runtime::Error::Denied => EACCES,
        _ => EINVAL,
    })
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
fn alloc_pages(pages: usize, _writable: bool) -> Result<usize, c_int> {
    let bytes = pages.checked_mul(PAGE_SIZE).ok_or(ENOMEM)?;
    let layout = alloc::alloc::Layout::from_size_align(bytes, PAGE_SIZE).map_err(|_| ENOMEM)?;
    // SAFETY: `layout` has non-zero page-multiple size and power-of-two alignment 4096.
    let ptr = unsafe { alloc::alloc::alloc_zeroed(layout) };
    if ptr.is_null() {
        Err(ENOMEM)
    } else {
        Ok(ptr as usize)
    }
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
fn free_pages(addr: usize, pages: usize) {
    if let Some(bytes) = pages.checked_mul(PAGE_SIZE)
        && let Ok(layout) = alloc::alloc::Layout::from_size_align(bytes, PAGE_SIZE)
    {
        // SAFETY: `addr` was allocated by `alloc_zeroed` with this exact `layout`.
        unsafe { alloc::alloc::dealloc(addr as *mut u8, layout) };
    }
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
fn protect_pages(_addr: usize, _pages: usize, _writable: bool) -> Result<(), c_int> {
    Ok(())
}

/// Returns the number of currently active `rustic_mmap` regions (for zero-leak tests).
pub fn active_mapping_count() -> usize {
    MAPPINGS.lock().iter().flatten().count()
}

/// Returns the tracked protection flags for the active mapping starting at `addr`.
pub fn mapping_prot(addr: *const c_void) -> Option<c_int> {
    let target = addr as usize;
    MAPPINGS
        .lock()
        .iter()
        .flatten()
        .find(|m| m.addr == target)
        .map(|m| m.prot)
}

/// Helper to test null vs `MAP_FAILED`.
pub fn is_map_failed(ptr: *mut c_void) -> bool {
    ptr::eq(ptr, MAP_FAILED)
}
