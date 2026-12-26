// SPDX-License-Identifier: Apache-2.0
//! Strict W^X static `ET_EXEC` ELF64 emitter for RusticOS `rcc` (`M73`).

use alloc::{vec, vec::Vec};

use crate::codegen::TEXT_VADDR;

const PAGE_SIZE: usize = 4096;
const ELF64_EHDR_SIZE: u16 = 64;
const ELF64_PHDR_SIZE: u16 = 56;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const PF_R: u32 = 4;

fn align_up(n: usize, align: usize) -> usize {
    n.div_ceil(align) * align
}

/// Packages compiled `.text` (`PF_R | PF_X`) and optional `.rodata` (`PF_R`) sections
/// into a strict W^X static `ET_EXEC` ELF64 image compatible with `rustic_kernel::process::elf`.
pub fn emit_elf64(text: &[u8], rodata: &[u8]) -> Vec<u8> {
    let text_off = PAGE_SIZE;
    let text_len = text.len().max(1);
    let text_pages = align_up(text_len, PAGE_SIZE);

    let has_rodata = !rodata.is_empty();
    let phnum: u16 = if has_rodata { 2 } else { 1 };
    let rodata_off = text_off + text_pages;
    let rodata_vaddr = TEXT_VADDR + text_pages as u64;

    let total_len = if has_rodata {
        rodata_off + rodata.len()
    } else {
        text_off + text.len()
    };

    let mut out = vec![0u8; total_len];

    // ELF64 Header (64 bytes)
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2; // ELFCLASS64
    out[5] = 1; // ELFDATA2LSB
    out[6] = 1; // EV_CURRENT
    out[7] = 0; // ELFOSABI_NONE
    // bytes 8..16 remain 0
    out[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    out[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    out[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    out[24..32].copy_from_slice(&TEXT_VADDR.to_le_bytes()); // e_entry
    out[32..40].copy_from_slice(&(u64::from(ELF64_EHDR_SIZE)).to_le_bytes()); // e_phoff = 64
    // e_shoff = 0, e_flags = 0
    out[52..54].copy_from_slice(&ELF64_EHDR_SIZE.to_le_bytes());
    out[54..56].copy_from_slice(&ELF64_PHDR_SIZE.to_le_bytes());
    out[56..58].copy_from_slice(&phnum.to_le_bytes());

    // Program Header 0: `.text` (`PF_R | PF_X`)
    write_phdr(
        &mut out[64..120],
        PT_LOAD,
        PF_R | PF_X,
        text_off as u64,
        TEXT_VADDR,
        text.len() as u64,
        text.len() as u64,
        PAGE_SIZE as u64,
    );

    // Program Header 1: `.rodata` (`PF_R` strictly non-executable, non-writable)
    if has_rodata {
        write_phdr(
            &mut out[120..176],
            PT_LOAD,
            PF_R,
            rodata_off as u64,
            rodata_vaddr,
            rodata.len() as u64,
            rodata.len() as u64,
            PAGE_SIZE as u64,
        );
    }

    // Copy `.text` and `.rodata` payloads at page-aligned offsets.
    out[text_off..text_off + text.len()].copy_from_slice(text);
    if has_rodata {
        out[rodata_off..rodata_off + rodata.len()].copy_from_slice(rodata);
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn write_phdr(
    dst: &mut [u8],
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
) {
    dst[0..4].copy_from_slice(&p_type.to_le_bytes());
    dst[4..8].copy_from_slice(&p_flags.to_le_bytes());
    dst[8..16].copy_from_slice(&p_offset.to_le_bytes());
    dst[16..24].copy_from_slice(&p_vaddr.to_le_bytes());
    dst[24..32].copy_from_slice(&p_vaddr.to_le_bytes()); // p_paddr
    dst[32..40].copy_from_slice(&p_filesz.to_le_bytes());
    dst[40..48].copy_from_slice(&p_memsz.to_le_bytes());
    dst[48..56].copy_from_slice(&p_align.to_le_bytes());
}
