// SPDX-License-Identifier: Apache-2.0
//! Freestanding Ring-3 ELF64 dynamic linker (`/lib/ld-rustic.so`) entry trampoline.
//!
//! Preserves the kernel-prepared SysV auxiliary vector stack (`rsp`) and RusticOS
//! bootstrap registers `(rdi, rsi, rdx)`, links all `DT_NEEDED` shared objects
//! from VFS under strict hardware `W^X` + `PT_GNU_RELRO`, runs constructors,
//! releases the temporary VFS transfer VMO via `disconnect_keep_endpoint`, and
//! transfers control directly to the application's `AT_ENTRY`.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::{format, vec::Vec};
use core::ptr;

use rustic_ld_rustic::elf_dyn::{
    AT_NULL, AuxvInfo, LinkError, LinkerState, MemoryAccess, parse_auxv,
};
use rustic_sdk::{memory::raw, process, runtime, vfs::VfsClient};

core::arch::global_asm!(
    ".section .text._start,\"ax\"",
    ".global _start",
    "_start:",
    "cld",
    "mov r12, rdi",
    "mov r13, rsi",
    "mov r14, rdx",
    "mov r15, rsp",
    "and rsp, -16",
    "mov rdi, r15",
    "mov rsi, r12",
    "mov rdx, r13",
    "mov rcx, r14",
    "call ld_rustic_bootstrap",
    "mov rdi, r12",
    "mov rsi, r13",
    "mov rdx, r14",
    "mov rsp, r15",
    "jmp rax",
);

struct GuestMemory;

impl MemoryAccess for GuestMemory {
    fn read_bytes(&self, addr: u64, out: &mut [u8]) -> bool {
        if addr < 0x1000 || addr.checked_add(out.len() as u64).is_none() {
            return false;
        }
        let src = ptr::with_exposed_provenance::<u8>(addr as usize);
        // SAFETY: Caller passes validated user-space addresses inside the mapped process
        // image or heap window; `out` is a disjoint writable stack/heap slice.
        unsafe {
            ptr::copy_nonoverlapping(src, out.as_mut_ptr(), out.len());
        }
        true
    }

    fn write_bytes(&mut self, addr: u64, data: &[u8]) -> bool {
        if addr < 0x1000 || addr.checked_add(data.len() as u64).is_none() {
            return false;
        }
        let dst = ptr::with_exposed_provenance_mut::<u8>(addr as usize);
        // SAFETY: Caller validates `addr..addr+data.len()` lies inside a writable `PT_LOAD`
        // or freshly mapped writable shared-object span disjoint from `data`.
        unsafe {
            ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len());
        }
        true
    }
}

fn fail(msg: &[u8]) -> ! {
    let _ = runtime::console_write(msg);
    process::exit(127)
}

fn read_stack_u64(addr: u64) -> Option<u64> {
    if addr < 0x1000 || !addr.is_multiple_of(8) {
        return None;
    }
    let ptr = ptr::with_exposed_provenance::<u64>(addr as usize);
    // SAFETY: `addr` is 8-byte aligned inside the kernel-mapped initial SysV stack frame
    // below `base_rsp`, bounded strictly by walking until the `AT_NULL` sentinel.
    Some(unsafe { ptr::read(ptr) })
}

fn read_auxv_from_rsp(auxv_rsp: u64) -> Option<AuxvInfo> {
    let mut cur = auxv_rsp;
    let argc = read_stack_u64(cur)?;
    if argc > 64 {
        return None;
    }
    cur = cur.checked_add(8)?.checked_add(argc.checked_mul(8)?)?;
    if read_stack_u64(cur)? != 0 {
        return None;
    }
    cur = cur.checked_add(8)?;
    let mut saw_env_null = false;
    for _ in 0..64 {
        let env = read_stack_u64(cur)?;
        cur = cur.checked_add(8)?;
        if env == 0 {
            saw_env_null = true;
            break;
        }
    }
    if !saw_env_null {
        return None;
    }
    let mut words = [0u64; 64];
    let mut len = 0usize;
    while len + 2 <= words.len() {
        let tag = read_stack_u64(cur)?;
        let val = read_stack_u64(cur.checked_add(8)?)?;
        words[len] = tag;
        words[len + 1] = val;
        len += 2;
        cur = cur.checked_add(16)?;
        if tag == AT_NULL {
            break;
        }
    }
    parse_auxv(&words[..len])
}

fn load_library_bytes(vfs: &mut VfsClient, soname: &str) -> Result<Vec<u8>, LinkError> {
    if soname.starts_with('/') {
        vfs.read_to_vec(soname)
            .map_err(|_| LinkError::LibraryNotFound)
    } else {
        let path = format!("/lib/{soname}");
        vfs.read_to_vec(&path)
            .map_err(|_| LinkError::LibraryNotFound)
    }
}

#[unsafe(no_mangle)]
extern "C" fn ld_rustic_bootstrap(auxv_rsp: u64, arg0: u64, _arg1: u64, _arg2: u64) -> u64 {
    if process::verify_versions().is_err() {
        fail(b"ld-rustic: ABI version mismatch\n");
    }
    let Some(auxv) = read_auxv_from_rsp(auxv_rsp) else {
        fail(b"ld-rustic: invalid auxv\n");
    };

    let mut mem = GuestMemory;
    let mut linker = LinkerState::new();
    if linker.register_main(&mem, &auxv).is_err() {
        fail(b"ld-rustic: failed to parse main ELF headers\n");
    }

    if linker.has_pending_needed() {
        if arg0 == 0 {
            fail(b"ld-rustic: missing VFS endpoint for DT_NEEDED\n");
        }
        let Ok(mut vfs) = VfsClient::connect(arg0) else {
            fail(b"ld-rustic: VFS connect failed\n");
        };
        let resolve_res = linker.resolve_dependencies(
            &mut mem,
            &mut |soname| load_library_bytes(&mut vfs, soname),
            &mut |pages| raw::map(None, pages, true).map_err(|_| LinkError::AllocationFailed),
        );
        // Always release the temporary transfer VMO while keeping `arg0` open for the app.
        vfs.disconnect_keep_endpoint();
        if resolve_res.is_err() {
            fail(b"ld-rustic: failed to resolve DT_NEEDED library\n");
        }
    }

    if linker.apply_all_relocations(&mut mem).is_err() {
        fail(b"ld-rustic: relocation failed\n");
    }

    // Transition shared-library RX/RO/RELRO segments and main app RELRO under strict W^X.
    for obj in linker.objects() {
        if !obj.is_main {
            for span in &obj.rx_spans {
                if raw::protect_exec(span.base, span.pages).is_err() {
                    fail(b"ld-rustic: protect_exec failed\n");
                }
            }
            for span in &obj.ro_spans {
                if raw::protect(span.base, span.pages, false).is_err() {
                    fail(b"ld-rustic: protect RO failed\n");
                }
            }
        }
        if let Some(relro) = obj.relro_span
            && raw::protect(relro.base, relro.pages, false).is_err()
        {
            fail(b"ld-rustic: protect RELRO failed\n");
        }
    }

    let Ok(init_fns) = linker.collect_init_fns(&mem) else {
        fail(b"ld-rustic: invalid DT_INIT entry\n");
    };
    drop(linker);

    for addr in init_fns {
        // SAFETY: `addr` was verified by `collect_init_fns` to lie within an executable
        // `PT_LOAD` segment of a loaded object whose segments are now hardware RX.
        let init_fn: extern "C" fn() = unsafe { core::mem::transmute(addr as usize) };
        init_fn();
    }

    auxv.entry
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    fail(b"ld-rustic: panic\n")
}
