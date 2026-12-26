// SPDX-License-Identifier: Apache-2.0
//! Freestanding `#![no_std]` POSIX `dlopen`/`dlsym`/`dlclose`/`dlerror` dynamic loader.
//!
//! Manages loaded `ET_DYN` shared objects in a mutex-protected [`DlRegistry`] under
//! strict hardware `W^X` (delegating ELF mapping and symbol resolution to [`crate::dlfcn_elf`]).

use core::ptr;

use crate::dlfcn_elf::{DlObject, free_pages, load_et_dyn};
use crate::{c_char, c_int, c_void};
use rustic_std::sync::Mutex;

pub const RTLD_LAZY: c_int = 1;
pub const RTLD_NOW: c_int = 2;
pub const RTLD_LOCAL: c_int = 0;
pub const RTLD_GLOBAL: c_int = 0x100;

const MAX_HANDLES: usize = 16;

static DL_TOKENS: [u8; MAX_HANDLES] = [0u8; MAX_HANDLES];
static REGISTRY: Mutex<DlRegistry> = Mutex::new(DlRegistry::new());

struct DlRegistry {
    slots: [Option<DlObject>; MAX_HANDLES],
    last_error: Option<&'static [u8]>,
}

impl DlRegistry {
    const fn new() -> Self {
        Self {
            slots: [const { None }; MAX_HANDLES],
            last_error: None,
        }
    }
}

fn handle_from_slot(slot: usize) -> *mut c_void {
    (&raw const DL_TOKENS[slot]).cast_mut().cast()
}

fn slot_from_handle(handle: *mut c_void) -> Option<usize> {
    let base = (&raw const DL_TOKENS[0]) as usize;
    let addr = handle as usize;
    (addr >= base && addr < base + MAX_HANDLES).then_some(addr - base)
}

/// Loads an `ET_DYN` ELF64 shared library from raw bytes into strict `W^X` pages.
pub fn rustic_dlopen_bytes(name: &str, elf_bytes: &[u8], flags: c_int) -> *mut c_void {
    if (flags & (RTLD_LAZY | RTLD_NOW)) == 0 || (flags & !(RTLD_LAZY | RTLD_NOW | RTLD_GLOBAL)) != 0
    {
        REGISTRY.lock().last_error = Some(b"dlopen: invalid flags\0");
        return ptr::null_mut();
    }
    let mut reg = REGISTRY.lock();
    if !name.is_empty()
        && let Some((idx, obj)) = reg
            .slots
            .iter_mut()
            .enumerate()
            .find_map(|(i, s)| s.as_mut().filter(|o| o.name == name).map(|o| (i, o)))
    {
        obj.refs += 1;
        obj.global |= (flags & RTLD_GLOBAL) != 0;
        reg.last_error = None;
        return handle_from_slot(idx);
    }
    let Some(slot) = reg.slots.iter().position(Option::is_none) else {
        reg.last_error = Some(b"dlopen: handle table full\0");
        return ptr::null_mut();
    };
    match load_et_dyn(name, elf_bytes, (flags & RTLD_GLOBAL) != 0, &reg.slots) {
        Ok(obj) => {
            reg.slots[slot] = Some(obj);
            reg.last_error = None;
            handle_from_slot(slot)
        }
        Err(msg) => {
            reg.last_error = Some(msg);
            ptr::null_mut()
        }
    }
}

/// Loads a shared library by `filename` via the scoped Ring-3 POSIX/VFS layer.
pub fn rustic_dlopen(filename: &str, flags: c_int) -> *mut c_void {
    if filename.is_empty() || filename.contains("..") {
        REGISTRY.lock().last_error = Some(b"dlopen: invalid path\0");
        return ptr::null_mut();
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        let path = if filename.starts_with('/') {
            alloc::string::String::from(filename)
        } else {
            alloc::format!("/lib/{filename}")
        };
        let bytes = crate::ui::with_guest_posix(|bus, st| {
            let fd = st.open(bus, &path, crate::O_RDONLY)?;
            let mut data = alloc::vec::Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                match st.read(fd, &mut chunk) {
                    Ok(0) => break,
                    Ok(n) => data.extend_from_slice(&chunk[..n]),
                    Err(e) => {
                        let _ = st.close(bus, fd);
                        return Err(e);
                    }
                }
            }
            let _ = st.close(bus, fd);
            Ok(data)
        });
        match bytes {
            Ok(raw) => rustic_dlopen_bytes(filename, &raw, flags),
            Err(_) => {
                REGISTRY.lock().last_error = Some(b"dlopen: unable to read shared object\0");
                ptr::null_mut()
            }
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        let _ = flags;
        REGISTRY.lock().last_error = Some(b"dlopen: VFS unavailable on host\0");
        ptr::null_mut()
    }
}

/// Resolves exported `symbol` inside loaded shared object `handle`.
pub fn rustic_dlsym(handle: *mut c_void, symbol: &str) -> *mut c_void {
    let mut reg = REGISTRY.lock();
    let Some(slot) = slot_from_handle(handle) else {
        reg.last_error = Some(b"dlsym: invalid handle\0");
        return ptr::null_mut();
    };
    let Some(obj) = reg.slots[slot].as_ref() else {
        reg.last_error = Some(b"dlsym: closed handle\0");
        return ptr::null_mut();
    };
    match obj.lookup(symbol.as_bytes()) {
        Some(addr) => {
            reg.last_error = None;
            ptr::with_exposed_provenance_mut(addr as usize)
        }
        None => {
            reg.last_error = Some(b"dlsym: symbol not found\0");
            ptr::null_mut()
        }
    }
}

/// Decrements reference count and unmaps `handle` cleanly when unused.
pub fn rustic_dlclose(handle: *mut c_void) -> c_int {
    let mut reg = REGISTRY.lock();
    let Some(slot) = slot_from_handle(handle) else {
        reg.last_error = Some(b"dlclose: invalid handle\0");
        return -1;
    };
    let Some(obj) = reg.slots[slot].as_mut() else {
        reg.last_error = Some(b"dlclose: invalid handle\0");
        return -1;
    };
    if obj.refs > 1 {
        obj.refs -= 1;
        reg.last_error = None;
        return 0;
    }
    let removed = reg.slots[slot].take().unwrap();
    reg.last_error = None;
    drop(reg);
    free_pages(removed.base, removed.pages);
    0
}

/// Returns and clears the most recent dynamic-loader error message, or null.
pub fn rustic_dlerror() -> *const c_char {
    match REGISTRY.lock().last_error.take() {
        Some(msg) => msg.as_ptr().cast(),
        None => ptr::null(),
    }
}

/// Returns active loaded shared-object handle count (for zero-leak tests).
pub fn active_dl_handles() -> usize {
    REGISTRY.lock().slots.iter().flatten().count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dlfcn_elf::make_test_so;

    #[test]
    fn dlopen_dlsym_dlerror_and_dlclose_roundtrip() {
        let h = rustic_dlopen_bytes("libplugin.so", &make_test_so(), RTLD_NOW | RTLD_LOCAL);
        assert!(!h.is_null() && rustic_dlerror().is_null());
        let sym = rustic_dlsym(h, "plugin_entry");
        assert!(!sym.is_null());
        let rel_ptr = ptr::with_exposed_provenance::<u64>((sym as usize) - 0x1020 + 0x2300);
        // SAFETY: `base + 0x2300` lies inside our live mapped writable segment of `h`.
        assert_eq!(unsafe { ptr::read(rel_ptr) } as usize, sym as usize);
        assert!(rustic_dlsym(h, "unknown_sym").is_null() && !rustic_dlerror().is_null());
        assert!(rustic_dlerror().is_null());
        assert_eq!(rustic_dlclose(h), 0);
        assert_eq!(rustic_dlclose(h), -1);
        assert!(!rustic_dlerror().is_null() && active_dl_handles() == 0);
    }
}
