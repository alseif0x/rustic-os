// SPDX-License-Identifier: Apache-2.0
//! Userspace ELF64 dynamic linker (`/lib/ld-rustic.so`) library crate.
//!
//! All ELF64 dynamic section decoding, `.gnu.hash` / SysV `.hash` symbol resolution,
//! recursive `DT_NEEDED` dependency loading, `R_X86_64_*` relocation application,
//! `PT_GNU_RELRO` calculation, and `DT_INIT` / `DT_INIT_ARRAY` collection live in
//! pure `#![forbid(unsafe_code)]` Rust in [`elf_dyn`].
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod elf_dyn;
pub mod elf_format;
#[cfg(test)]
mod elf_test_img;

pub use elf_dyn::{LinkerState, LoadedObject};
pub use elf_format::{
    AT_BASE, AT_ENTRY, AT_NULL, AT_PAGESZ, AT_PHDR, AT_PHENT, AT_PHNUM, AuxvInfo, DynTable,
    LinkError, MappedSegment, MemoryAccess, PageSpan, elf_hash, gnu_hash, parse_auxv,
    parse_sysv_stack_auxv,
};
