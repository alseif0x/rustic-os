// SPDX-License-Identifier: Apache-2.0
//! C11 `malloc` / `calloc` / `realloc` / `free` layered over Rust's `#[global_allocator]`
//! with 16-byte aligned size-prefixed headers.

use alloc::alloc::{Layout, alloc, alloc_zeroed, dealloc};
use core::ptr;

use crate::{ENOMEM, c_void, set_errno, size_t};

const HEADER_ALIGN: usize = 16;
const HEADER_SIZE: usize = 16;
const MAGIC: u64 = 0x5255_5354_4943_4D41; // "RUSTICMA"

#[repr(C, align(16))]
struct AllocHeader {
    magic: u64,
    user_size: usize,
}

const _: () = assert!(core::mem::size_of::<AllocHeader>() == HEADER_SIZE);

fn total_layout(user_size: usize) -> Option<Layout> {
    let total = user_size.checked_add(HEADER_SIZE)?;
    Layout::from_size_align(total, HEADER_ALIGN).ok()
}

/// Allocates `size` bytes with 16-byte alignment (returning a unique non-null or null on OOM).
pub fn rustic_malloc(size: size_t) -> *mut c_void {
    let effective = size.max(1);
    let Some(layout) = total_layout(effective) else {
        set_errno(ENOMEM);
        return ptr::null_mut();
    };
    // SAFETY: `layout` has non-zero size (`>= 17`) and valid power-of-two alignment 16.
    let raw = unsafe { alloc(layout) };
    if raw.is_null() {
        set_errno(ENOMEM);
        return ptr::null_mut();
    }
    let header = raw.cast::<AllocHeader>();
    // SAFETY: `raw` is 16-byte aligned and holds at least `HEADER_SIZE + effective` writable bytes.
    unsafe {
        header.write(AllocHeader {
            magic: MAGIC,
            user_size: effective,
        });
        raw.add(HEADER_SIZE).cast::<c_void>()
    }
}

/// Allocates zero-initialized array of `nmemb * size` bytes with overflow checking.
pub fn rustic_calloc(nmemb: size_t, size: size_t) -> *mut c_void {
    let Some(bytes) = nmemb.checked_mul(size) else {
        set_errno(ENOMEM);
        return ptr::null_mut();
    };
    let effective = bytes.max(1);
    let Some(layout) = total_layout(effective) else {
        set_errno(ENOMEM);
        return ptr::null_mut();
    };
    // SAFETY: `layout` has non-zero size and alignment 16.
    let raw = unsafe { alloc_zeroed(layout) };
    if raw.is_null() {
        set_errno(ENOMEM);
        return ptr::null_mut();
    }
    let header = raw.cast::<AllocHeader>();
    // SAFETY: `raw` is 16-byte aligned and wholly allocated for `HEADER_SIZE + effective` bytes.
    unsafe {
        header.write(AllocHeader {
            magic: MAGIC,
            user_size: effective,
        });
        raw.add(HEADER_SIZE).cast::<c_void>()
    }
}

/// Frees a pointer previously allocated by [`rustic_malloc`], [`rustic_calloc`], or [`rustic_realloc`].
///
/// # Safety
/// `ptr` must be null or a live allocation previously returned by this module and not yet freed.
pub unsafe fn rustic_free(ptr: *mut c_void) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `ptr` came from `rustic_malloc`/`calloc`/`realloc`, which always
    // reserves an immediately preceding 16-byte aligned `AllocHeader`.
    let raw = unsafe { ptr.cast::<u8>().sub(HEADER_SIZE) };
    // SAFETY: `raw` points to the live `AllocHeader` written on allocation.
    let hdr = unsafe { raw.cast::<AllocHeader>().read() };
    debug_assert_eq!(hdr.magic, MAGIC, "corrupted rustic-libc allocation header");
    if hdr.magic != MAGIC {
        return;
    }
    if let Some(layout) = total_layout(hdr.user_size) {
        // SAFETY: `raw` was allocated by `alloc`/`alloc_zeroed` with this exact `layout`.
        unsafe { dealloc(raw, layout) };
    }
}

/// Resizes an existing allocation to `new_size` bytes, preserving `min(old_size, new_size)` bytes.
///
/// # Safety
/// `ptr` must be null or a live allocation previously returned by this module.
pub unsafe fn rustic_realloc(ptr: *mut c_void, new_size: size_t) -> *mut c_void {
    if ptr.is_null() {
        return rustic_malloc(new_size);
    }
    if new_size == 0 {
        // SAFETY: Caller guarantees `ptr` is a live allocation from this module.
        unsafe { rustic_free(ptr) };
        return ptr::null_mut();
    }
    // SAFETY: Caller guarantees `ptr` came from this module with a valid preceding `AllocHeader`.
    let raw = unsafe { ptr.cast::<u8>().sub(HEADER_SIZE) };
    // SAFETY: `raw` points to a live initialized `AllocHeader`.
    let hdr = unsafe { raw.cast::<AllocHeader>().read() };
    if hdr.magic != MAGIC {
        set_errno(ENOMEM);
        return ptr::null_mut();
    }
    let next = rustic_malloc(new_size);
    if next.is_null() {
        return ptr::null_mut();
    }
    let copy_len = hdr.user_size.min(new_size);
    // SAFETY: `ptr` has `hdr.user_size >= copy_len` readable bytes, `next` is a freshly allocated
    // disjoint buffer with `new_size >= copy_len` writable bytes.
    unsafe {
        ptr::copy_nonoverlapping(ptr.cast::<u8>(), next.cast::<u8>(), copy_len);
        rustic_free(ptr);
    }
    next
}
