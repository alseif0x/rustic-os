// SPDX-License-Identifier: Apache-2.0
//! Strict W^X static `ET_EXEC` ELF64 emitter for RusticOS `rcc` v2 (`M82`).

use alloc::{vec, vec::Vec};

use crate::codegen::TEXT_VADDR;

const PAGE_SIZE: usize = 4096;
const ELF64_EHDR_SIZE: u16 = 64;
const ELF64_PHDR_SIZE: u16 = 56;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

fn align_up(n: usize, align: usize) -> usize {
    n.div_ceil(align) * align
}

/// Computes the canonical page-aligned virtual load addresses `(rodata_vaddr, data_vaddr)`
/// for a compiled binary with `text_len` bytes of `.text` and `rodata_len` bytes of `.rodata`.
pub fn section_vaddrs(text_len: usize, rodata_len: usize) -> (u64, u64) {
    let text_pages = align_up(text_len.max(1), PAGE_SIZE) as u64;
    let rodata_vaddr = TEXT_VADDR + text_pages;
    let rodata_pages = if rodata_len > 0 {
        align_up(rodata_len, PAGE_SIZE) as u64
    } else {
        0
    };
    let data_vaddr = rodata_vaddr + rodata_pages;
    (rodata_vaddr, data_vaddr)
}

/// Packages compiled `.text` (`PF_R | PF_X`) and optional `.rodata` (`PF_R`) sections
/// into a strict W^X static `ET_EXEC` ELF64 image compatible with `rustic_kernel::process::elf`.
pub fn emit_elf64(text: &[u8], rodata: &[u8]) -> Vec<u8> {
    emit_elf64_sections(text, rodata, &[], 0)
}

/// Packages `.text` (`PF_R | PF_X`), optional `.rodata` (`PF_R`), and optional `.data`/`.bss`
/// (`PF_R | PF_W`, strictly non-executable) into a strict W^X static `ET_EXEC` ELF64 image.
pub fn emit_elf64_sections(text: &[u8], rodata: &[u8], data: &[u8], bss_size: usize) -> Vec<u8> {
    let text_off = PAGE_SIZE;
    let text_pages = align_up(text.len().max(1), PAGE_SIZE);

    let has_rodata = !rodata.is_empty();
    let rodata_off = text_off + text_pages;
    let rodata_pages = if has_rodata {
        align_up(rodata.len(), PAGE_SIZE)
    } else {
        0
    };

    let has_data = !data.is_empty() || bss_size > 0;
    let data_off = rodata_off + rodata_pages;
    let (rodata_vaddr, data_vaddr) = section_vaddrs(text.len(), rodata.len());

    let phnum: u16 = 1 + u16::from(has_rodata) + u16::from(has_data);
    let total_len = if has_data {
        data_off + data.len()
    } else if has_rodata {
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
    out[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    out[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    out[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    out[24..32].copy_from_slice(&TEXT_VADDR.to_le_bytes()); // e_entry
    out[32..40].copy_from_slice(&(u64::from(ELF64_EHDR_SIZE)).to_le_bytes()); // e_phoff = 64
    out[52..54].copy_from_slice(&ELF64_EHDR_SIZE.to_le_bytes());
    out[54..56].copy_from_slice(&ELF64_PHDR_SIZE.to_le_bytes());
    out[56..58].copy_from_slice(&phnum.to_le_bytes());

    let mut ph_cursor = usize::from(ELF64_EHDR_SIZE);
    let ph_step = usize::from(ELF64_PHDR_SIZE);

    // Program Header 0: `.text` (`PF_R | PF_X`)
    write_phdr(
        &mut out[ph_cursor..ph_cursor + ph_step],
        PT_LOAD,
        PF_R | PF_X,
        text_off as u64,
        TEXT_VADDR,
        text.len() as u64,
        text.len() as u64,
        PAGE_SIZE as u64,
    );
    ph_cursor += ph_step;

    // Optional `.rodata` (`PF_R` strictly non-executable, non-writable)
    if has_rodata {
        write_phdr(
            &mut out[ph_cursor..ph_cursor + ph_step],
            PT_LOAD,
            PF_R,
            rodata_off as u64,
            rodata_vaddr,
            rodata.len() as u64,
            rodata.len() as u64,
            PAGE_SIZE as u64,
        );
        ph_cursor += ph_step;
    }

    // Optional `.data` + `.bss` (`PF_R | PF_W` strictly non-executable)
    if has_data {
        let memsz = (data.len() + bss_size) as u64;
        write_phdr(
            &mut out[ph_cursor..ph_cursor + ph_step],
            PT_LOAD,
            PF_R | PF_W,
            data_off as u64,
            data_vaddr,
            data.len() as u64,
            memsz,
            PAGE_SIZE as u64,
        );
    }

    // Copy section payloads at page-aligned file offsets.
    out[text_off..text_off + text.len()].copy_from_slice(text);
    if has_rodata {
        out[rodata_off..rodata_off + rodata.len()].copy_from_slice(rodata);
    }
    if !data.is_empty() {
        out[data_off..data_off + data.len()].copy_from_slice(data);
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
