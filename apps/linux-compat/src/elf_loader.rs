// SPDX-License-Identifier: Apache-2.0
//! Pure `#![forbid(unsafe_code)]` Linux `x86_64` static-PIE (`ET_DYN`) ELF64 parser,
//! relocation extractor (`R_X86_64_RELATIVE` + `R_X86_64_IRELATIVE`), and SysV initial
//! stack / auxiliary vector (`AT_*`) builder.
#![forbid(unsafe_code)]

use alloc::{vec, vec::Vec};

pub const PAGE_SIZE: u64 = 4096;
pub const EHDR_SIZE: usize = 64;
pub const PHDR_SIZE: usize = 56;
pub const DYN_SIZE: usize = 16;
pub const RELA_SIZE: usize = 24;

pub const ELFOSABI_SYSV: u8 = 0;
pub const ELFOSABI_GNU: u8 = 3;
pub const ET_DYN: u16 = 3;
pub const EM_X86_64: u16 = 62;

pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_INTERP: u32 = 3;
pub const PT_PHDR: u32 = 6;
pub const PT_TLS: u32 = 7;
pub const PT_GNU_RELRO: u32 = 0x6474_e552;

pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

pub const DT_NULL: u64 = 0;
pub const DT_PLTRELSZ: u64 = 2;
pub const DT_RELA: u64 = 7;
pub const DT_RELASZ: u64 = 8;
pub const DT_RELAENT: u64 = 9;
pub const DT_PLTREL: u64 = 20;
pub const DT_JMPREL: u64 = 23;

pub const R_X86_64_NONE: u32 = 0;
pub const R_X86_64_RELATIVE: u32 = 8;
pub const R_X86_64_IRELATIVE: u32 = 37;

pub const AT_NULL: u64 = 0;
pub const AT_PHDR: u64 = 3;
pub const AT_PHENT: u64 = 4;
pub const AT_PHNUM: u64 = 5;
pub const AT_PAGESZ: u64 = 6;
pub const AT_BASE: u64 = 7;
pub const AT_FLAGS: u64 = 8;
pub const AT_ENTRY: u64 = 9;
pub const AT_UID: u64 = 11;
pub const AT_EUID: u64 = 12;
pub const AT_GID: u64 = 13;
pub const AT_EGID: u64 = 14;
pub const AT_HWCAP: u64 = 16;
pub const AT_CLKTCK: u64 = 17;
pub const AT_SECURE: u64 = 23;
pub const AT_RANDOM: u64 = 25;

pub const MAX_PHDRS: usize = 64;
pub const MAX_IMAGE_PAGES: u64 = 4096;
pub const MAX_RELOCATIONS: usize = 65_536;
const MAX_DYN_ENTRIES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElfError {
    InvalidHeader,
    UnsupportedOsAbi(u8),
    InterpreterRejected,
    InvalidPhdr,
    WxViolation,
    SegmentBounds,
    InvalidEntry,
    BudgetExceeded,
    InvalidDynamic,
    UnsupportedRelocation(u32),
    InvalidRelocationTarget,
    StackTooSmall,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadSegment {
    pub vaddr: u64,
    pub offset: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub writable: bool,
    pub executable: bool,
}

impl LoadSegment {
    pub fn page_span(&self, load_bias: u64) -> Option<PageSpan> {
        let start = load_bias.checked_add(self.vaddr)?;
        let end = start.checked_add(self.memsz)?.checked_add(PAGE_SIZE - 1)?;
        let sp = start & !(PAGE_SIZE - 1);
        let ep = end & !(PAGE_SIZE - 1);
        Some(PageSpan {
            base: sp,
            pages: (ep - sp) / PAGE_SIZE,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageSpan {
    pub base: u64,
    pub pages: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsTemplate {
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelroRange {
    pub vaddr: u64,
    pub memsz: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relocation {
    Relative { r_offset: u64, r_addend: u64 },
    IRelative { r_offset: u64, resolver_vaddr: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedLinuxElf {
    pub osabi: u8,
    pub entry_vaddr: u64,
    pub phoff: u64,
    pub phnum: u16,
    pub phdr_vaddr: Option<u64>,
    pub min_page: u64,
    pub max_page: u64,
    pub total_pages: u64,
    pub segments: Vec<LoadSegment>,
    pub tls: Option<TlsTemplate>,
    pub relro: Option<RelroRange>,
    pub relocations: Vec<Relocation>,
}

impl ParsedLinuxElf {
    /// Computes the runtime `AT_PHDR` virtual address for a given `load_bias`.
    pub fn runtime_phdr(&self, load_bias: u64) -> u64 {
        if let Some(va) = self.phdr_vaddr {
            return load_bias.wrapping_add(va);
        }
        let phdr_bytes = u64::from(self.phnum) * (PHDR_SIZE as u64);
        for seg in &self.segments {
            if self.phoff >= seg.offset
                && self.phoff.saturating_add(phdr_bytes) <= seg.offset.saturating_add(seg.filesz)
            {
                return load_bias.wrapping_add(seg.vaddr + (self.phoff - seg.offset));
            }
        }
        load_bias.wrapping_add(self.min_page + self.phoff)
    }

    /// Computes the page-aligned `PT_GNU_RELRO` read-only page span inside RW segments.
    pub fn relro_page_span(&self, load_bias: u64) -> Option<PageSpan> {
        let relro = self.relro?;
        if relro.memsz == 0 {
            return None;
        }
        let start = load_bias.checked_add(relro.vaddr)?;
        let end = start.checked_add(relro.memsz)?;
        let sp = start & !(PAGE_SIZE - 1);
        let ep = end & !(PAGE_SIZE - 1);
        if ep <= sp {
            return None;
        }
        let in_rw = self.segments.iter().any(|s| {
            if !s.writable || s.executable {
                return false;
            }
            s.page_span(load_bias).is_some_and(|span| {
                let s_end = span.base.saturating_add(span.pages * PAGE_SIZE);
                sp >= span.base && ep <= s_end
            })
        });
        in_rw.then_some(PageSpan {
            base: sp,
            pages: (ep - sp) / PAGE_SIZE,
        })
    }
}

fn rd_u16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}
fn rd_u32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}
fn rd_u64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

fn vaddr_to_offset(segments: &[LoadSegment], vaddr: u64, len: u64) -> Option<usize> {
    let end = vaddr.checked_add(len)?;
    for seg in segments {
        let seg_end = seg.vaddr.checked_add(seg.filesz)?;
        if vaddr >= seg.vaddr && end <= seg_end {
            let off = seg.offset.checked_add(vaddr - seg.vaddr)?;
            return usize::try_from(off).ok();
        }
    }
    None
}

fn is_in_segment(
    segments: &[LoadSegment],
    vaddr: u64,
    len: u64,
    want_w: bool,
    want_x: bool,
) -> bool {
    let Some(end) = vaddr.checked_add(len) else {
        return false;
    };
    segments.iter().any(|s| {
        s.writable == want_w
            && s.executable == want_x
            && vaddr >= s.vaddr
            && s.vaddr.checked_add(s.memsz).is_some_and(|se| end <= se)
    })
}

/// Parses an unmodified Linux `x86_64` static-PIE (`ET_DYN`) ELF64 binary.
pub fn parse_linux_static_pie(elf: &[u8]) -> Result<ParsedLinuxElf, ElfError> {
    if elf.len() < EHDR_SIZE || elf[0..4] != [0x7f, b'E', b'L', b'F'] || elf[4..7] != [2, 1, 1] {
        return Err(ElfError::InvalidHeader);
    }
    let osabi = elf[7];
    if osabi != ELFOSABI_SYSV && osabi != ELFOSABI_GNU {
        return Err(ElfError::UnsupportedOsAbi(osabi));
    }
    if rd_u16(elf, 16) != Some(ET_DYN)
        || rd_u16(elf, 18) != Some(EM_X86_64)
        || rd_u16(elf, 54) != Some(PHDR_SIZE as u16)
    {
        return Err(ElfError::InvalidHeader);
    }
    let entry_vaddr = rd_u64(elf, 24).ok_or(ElfError::InvalidHeader)?;
    let phoff = rd_u64(elf, 32).ok_or(ElfError::InvalidHeader)?;
    let phnum = rd_u16(elf, 56).ok_or(ElfError::InvalidHeader)?;
    if phnum == 0 || usize::from(phnum) > MAX_PHDRS {
        return Err(ElfError::InvalidHeader);
    }

    let mut segments = Vec::new();
    let mut phdr_vaddr = None;
    let mut tls = None;
    let mut relro = None;
    let mut dyn_seg: Option<(u64, u64)> = None;
    let (mut min_page, mut max_page) = (u64::MAX, 0u64);

    for i in 0..usize::from(phnum) {
        let off = usize::try_from(phoff)
            .ok()
            .and_then(|base| base.checked_add(i.checked_mul(PHDR_SIZE)?))
            .ok_or(ElfError::InvalidPhdr)?;
        let raw = elf.get(off..off + PHDR_SIZE).ok_or(ElfError::InvalidPhdr)?;
        let p_type = rd_u32(raw, 0).ok_or(ElfError::InvalidPhdr)?;
        let p_flags = rd_u32(raw, 4).ok_or(ElfError::InvalidPhdr)?;
        let p_offset = rd_u64(raw, 8).ok_or(ElfError::InvalidPhdr)?;
        let p_vaddr = rd_u64(raw, 16).ok_or(ElfError::InvalidPhdr)?;
        let p_filesz = rd_u64(raw, 32).ok_or(ElfError::InvalidPhdr)?;
        let p_memsz = rd_u64(raw, 40).ok_or(ElfError::InvalidPhdr)?;
        let p_align = rd_u64(raw, 48).ok_or(ElfError::InvalidPhdr)?;

        match p_type {
            PT_INTERP => return Err(ElfError::InterpreterRejected),
            PT_LOAD if p_memsz > 0 => {
                let writable = (p_flags & PF_W) != 0;
                let executable = (p_flags & PF_X) != 0;
                if writable && executable {
                    return Err(ElfError::WxViolation);
                }
                if p_filesz > p_memsz
                    || p_offset
                        .checked_add(p_filesz)
                        .is_none_or(|e| e > elf.len() as u64)
                {
                    return Err(ElfError::SegmentBounds);
                }
                let sp = p_vaddr & !(PAGE_SIZE - 1);
                let ep = p_vaddr
                    .checked_add(p_memsz)
                    .and_then(|v| v.checked_add(PAGE_SIZE - 1))
                    .ok_or(ElfError::SegmentBounds)?
                    & !(PAGE_SIZE - 1);
                min_page = min_page.min(sp);
                max_page = max_page.max(ep);
                segments.push(LoadSegment {
                    vaddr: p_vaddr,
                    offset: p_offset,
                    filesz: p_filesz,
                    memsz: p_memsz,
                    writable,
                    executable,
                });
            }
            PT_PHDR => phdr_vaddr = Some(p_vaddr),
            PT_TLS => {
                if p_filesz > p_memsz
                    || p_offset
                        .checked_add(p_filesz)
                        .is_none_or(|e| e > elf.len() as u64)
                {
                    return Err(ElfError::SegmentBounds);
                }
                tls = Some(TlsTemplate {
                    offset: p_offset,
                    vaddr: p_vaddr,
                    filesz: p_filesz,
                    memsz: p_memsz,
                    align: p_align.max(1),
                });
            }
            PT_GNU_RELRO => {
                relro = Some(RelroRange {
                    vaddr: p_vaddr,
                    memsz: p_memsz,
                })
            }
            PT_DYNAMIC => dyn_seg = Some((p_offset, p_filesz)),
            _ => {}
        }
    }

    if min_page >= max_page {
        return Err(ElfError::SegmentBounds);
    }
    for w in segments.iter().filter(|s| s.writable) {
        let ws = w.page_span(0).ok_or(ElfError::SegmentBounds)?;
        let we = ws.base + ws.pages * PAGE_SIZE;
        for x in segments.iter().filter(|s| s.executable) {
            let xs = x.page_span(0).ok_or(ElfError::SegmentBounds)?;
            let xe = xs.base + xs.pages * PAGE_SIZE;
            if ws.base < xe && xs.base < we {
                return Err(ElfError::WxViolation);
            }
        }
    }
    if !is_in_segment(&segments, entry_vaddr, 1, false, true) {
        return Err(ElfError::InvalidEntry);
    }
    let total_pages = (max_page - min_page) / PAGE_SIZE;
    if total_pages == 0 || total_pages > MAX_IMAGE_PAGES {
        return Err(ElfError::BudgetExceeded);
    }

    let relocations = match dyn_seg {
        Some((off, sz)) if sz > 0 => parse_relocations(elf, &segments, off, sz)?,
        _ => Vec::new(),
    };

    Ok(ParsedLinuxElf {
        osabi,
        entry_vaddr,
        phoff,
        phnum,
        phdr_vaddr,
        min_page,
        max_page,
        total_pages,
        segments,
        tls,
        relro,
        relocations,
    })
}

fn parse_relocations(
    elf: &[u8],
    segments: &[LoadSegment],
    dyn_off: u64,
    dyn_sz: u64,
) -> Result<Vec<Relocation>, ElfError> {
    let base = usize::try_from(dyn_off).map_err(|_| ElfError::InvalidDynamic)?;
    let max_n = (usize::try_from(dyn_sz).map_err(|_| ElfError::InvalidDynamic)? / DYN_SIZE)
        .min(MAX_DYN_ENTRIES);
    let (mut rela, mut relasz, mut relaent) = (0u64, 0u64, 0u64);
    let (mut jmprel, mut pltrelsz, mut pltrel) = (0u64, 0u64, 0u64);
    for i in 0..max_n {
        let o = base
            .checked_add(i * DYN_SIZE)
            .ok_or(ElfError::InvalidDynamic)?;
        let raw = elf.get(o..o + DYN_SIZE).ok_or(ElfError::InvalidDynamic)?;
        let tag = rd_u64(raw, 0).ok_or(ElfError::InvalidDynamic)?;
        let val = rd_u64(raw, 8).ok_or(ElfError::InvalidDynamic)?;
        match tag {
            DT_NULL => break,
            DT_RELA => rela = val,
            DT_RELASZ => relasz = val,
            DT_RELAENT => relaent = val,
            DT_JMPREL => jmprel = val,
            DT_PLTRELSZ => pltrelsz = val,
            DT_PLTREL => pltrel = val,
            _ => {}
        }
    }
    if (relaent != 0 && relaent != RELA_SIZE as u64) || (pltrel != 0 && pltrel != DT_RELA) {
        return Err(ElfError::InvalidDynamic);
    }
    let mut out = Vec::new();
    for (tbl_va, tbl_sz) in [(rela, relasz), (jmprel, pltrelsz)] {
        if tbl_va == 0 || tbl_sz == 0 {
            continue;
        }
        if !tbl_sz.is_multiple_of(RELA_SIZE as u64) {
            return Err(ElfError::InvalidDynamic);
        }
        let count =
            usize::try_from(tbl_sz / RELA_SIZE as u64).map_err(|_| ElfError::BudgetExceeded)?;
        if out.len().saturating_add(count) > MAX_RELOCATIONS {
            return Err(ElfError::BudgetExceeded);
        }
        let tbl_off = vaddr_to_offset(segments, tbl_va, tbl_sz).ok_or(ElfError::InvalidDynamic)?;
        for i in 0..count {
            let raw = elf
                .get(tbl_off + i * RELA_SIZE..tbl_off + (i + 1) * RELA_SIZE)
                .ok_or(ElfError::InvalidDynamic)?;
            let r_offset = rd_u64(raw, 0).ok_or(ElfError::InvalidDynamic)?;
            let r_info = rd_u64(raw, 8).ok_or(ElfError::InvalidDynamic)?;
            let r_addend = rd_u64(raw, 16).ok_or(ElfError::InvalidDynamic)?;
            let r_type = (r_info & 0xffff_ffff) as u32;
            match r_type {
                R_X86_64_NONE => continue,
                R_X86_64_RELATIVE => {
                    if !is_in_segment(segments, r_offset, 8, true, false) {
                        return Err(ElfError::InvalidRelocationTarget);
                    }
                    out.push(Relocation::Relative { r_offset, r_addend });
                }
                R_X86_64_IRELATIVE => {
                    if !is_in_segment(segments, r_offset, 8, true, false)
                        || !is_in_segment(segments, r_addend, 1, false, true)
                    {
                        return Err(ElfError::InvalidRelocationTarget);
                    }
                    out.push(Relocation::IRelative {
                        r_offset,
                        resolver_vaddr: r_addend,
                    });
                }
                other => return Err(ElfError::UnsupportedRelocation(other)),
            }
        }
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuxvConfig {
    pub phdr: u64,
    pub phent: u64,
    pub phnum: u64,
    pub base: u64,
    pub entry: u64,
    pub random: [u8; 16],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltStack {
    pub initial_rsp: u64,
    pub random_va: u64,
    pub bytes: Vec<u8>,
}

/// Builds a 16-byte-aligned Linux SysV `x86_64` initial stack image positioned at
/// `[initial_rsp .. stack_top)` containing `argc`, `argv`, `envp`, `AT_*`, and 16B `AT_RANDOM`.
pub fn build_sysv_stack(
    stack_top: u64,
    stack_size: usize,
    argv: &[&str],
    envp: &[&str],
    auxv: &AuxvConfig,
) -> Result<BuiltStack, ElfError> {
    if !stack_top.is_multiple_of(16) || stack_size < 512 || (stack_size as u64) > stack_top {
        return Err(ElfError::StackTooSmall);
    }
    let mut blob = Vec::new();
    let mut argv_rel = Vec::with_capacity(argv.len());
    for s in argv {
        argv_rel.push(blob.len());
        blob.extend_from_slice(s.as_bytes());
        blob.push(0);
    }
    let mut envp_rel = Vec::with_capacity(envp.len());
    for s in envp {
        envp_rel.push(blob.len());
        blob.extend_from_slice(s.as_bytes());
        blob.push(0);
    }
    let rand_rel = blob.len();
    blob.extend_from_slice(&auxv.random);

    let data_base = stack_top
        .checked_sub(blob.len() as u64)
        .ok_or(ElfError::StackTooSmall)?
        & !15;
    let random_va = data_base + rand_rel as u64;

    let aux_pairs: [(u64, u64); 16] = [
        (AT_PHDR, auxv.phdr),
        (AT_PHENT, auxv.phent),
        (AT_PHNUM, auxv.phnum),
        (AT_PAGESZ, PAGE_SIZE),
        (AT_BASE, auxv.base),
        (AT_FLAGS, 0),
        (AT_ENTRY, auxv.entry),
        (AT_UID, 1000),
        (AT_EUID, 1000),
        (AT_GID, 1000),
        (AT_EGID, 1000),
        (AT_HWCAP, 0),
        (AT_CLKTCK, 100),
        (AT_SECURE, 0),
        (AT_RANDOM, random_va),
        (AT_NULL, 0),
    ];

    let total_words = 1 + argv.len() + 1 + envp.len() + 1 + aux_pairs.len() * 2;
    let table_bytes = (total_words * 8) as u64;
    let initial_rsp = data_base
        .checked_sub(table_bytes)
        .ok_or(ElfError::StackTooSmall)?
        & !15;
    let used = usize::try_from(stack_top - initial_rsp).map_err(|_| ElfError::StackTooSmall)?;
    if used > stack_size {
        return Err(ElfError::StackTooSmall);
    }

    let mut bytes = vec![0u8; used];
    let data_off = (data_base - initial_rsp) as usize;
    bytes[data_off..data_off + blob.len()].copy_from_slice(&blob);

    let mut cursor = 0usize;
    let mut push = |word: u64| {
        bytes[cursor..cursor + 8].copy_from_slice(&word.to_le_bytes());
        cursor += 8;
    };
    push(argv.len() as u64);
    for rel in argv_rel {
        push(data_base + rel as u64);
    }
    push(0);
    for rel in envp_rel {
        push(data_base + rel as u64);
    }
    push(0);
    for (tag, val) in aux_pairs {
        push(tag);
        push(val);
    }

    Ok(BuiltStack {
        initial_rsp,
        random_va,
        bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u16(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u64(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn build_static_pie(osabi: u8, with_interp: bool, rwx: bool) -> Vec<u8> {
        let mut img = vec![0u8; 0x3000];
        img[0..4].copy_from_slice(b"\x7fELF");
        img[4..8].copy_from_slice(&[2, 1, 1, osabi]);
        put_u16(&mut img, 16, ET_DYN);
        put_u16(&mut img, 18, EM_X86_64);
        put_u32(&mut img, 20, 1);
        put_u64(&mut img, 24, 0x1000); // e_entry
        put_u64(&mut img, 32, 64); // e_phoff
        put_u16(&mut img, 54, PHDR_SIZE as u16);
        let phnum = if with_interp { 6 } else { 5 };
        put_u16(&mut img, 56, phnum);

        let mut ph = |idx: usize, ty: u32, fl: u32, off: u64, va: u64, fsz: u64, msz: u64| {
            let p = 64 + idx * PHDR_SIZE;
            put_u32(&mut img, p, ty);
            put_u32(&mut img, p + 4, fl);
            put_u64(&mut img, p + 8, off);
            put_u64(&mut img, p + 16, va);
            put_u64(&mut img, p + 32, fsz);
            put_u64(&mut img, p + 40, msz);
            put_u64(&mut img, p + 48, PAGE_SIZE);
        };
        ph(
            0,
            PT_PHDR,
            PF_R,
            64,
            64,
            u64::from(phnum) * 56,
            u64::from(phnum) * 56,
        );
        let text_flags = if rwx { PF_R | PF_W | PF_X } else { PF_R | PF_X };
        ph(1, PT_LOAD, text_flags, 0x0000, 0x0000, 0x1800, 0x1800);
        ph(2, PT_LOAD, PF_R | PF_W, 0x2000, 0x2000, 0x0400, 0x0800);
        ph(3, PT_DYNAMIC, PF_R | PF_W, 0x2000, 0x2000, 0x0100, 0x0100);
        ph(4, PT_GNU_RELRO, PF_R, 0x2000, 0x2000, 0x1000, 0x1000);
        if with_interp {
            ph(5, PT_INTERP, PF_R, 0x0400, 0x0400, 16, 16);
        }

        // Dynamic table at file/vaddr 0x2000 pointing to RELA at 0x1400 (2 entries = 48B).
        let dyn_entries = [
            (DT_RELA, 0x1400u64),
            (DT_RELASZ, 48),
            (DT_RELAENT, RELA_SIZE as u64),
            (DT_NULL, 0),
        ];
        for (i, (t, v)) in dyn_entries.into_iter().enumerate() {
            put_u64(&mut img, 0x2000 + i * 16, t);
            put_u64(&mut img, 0x2000 + i * 16 + 8, v);
        }
        // Relocation 0: R_X86_64_RELATIVE -> target 0x2100, addend 0x1040
        put_u64(&mut img, 0x1400, 0x2100);
        put_u64(&mut img, 0x1408, u64::from(R_X86_64_RELATIVE));
        put_u64(&mut img, 0x1410, 0x1040);
        // Relocation 1: R_X86_64_IRELATIVE -> target 0x2108, resolver 0x1080
        put_u64(&mut img, 0x1418, 0x2108);
        put_u64(&mut img, 0x1420, u64::from(R_X86_64_IRELATIVE));
        put_u64(&mut img, 0x1428, 0x1080);
        img
    }

    #[test]
    fn parses_linux_gnu_and_sysv_static_pie_with_relative_and_irelative() {
        for osabi in [ELFOSABI_SYSV, ELFOSABI_GNU] {
            let elf = build_static_pie(osabi, false, false);
            let parsed = parse_linux_static_pie(&elf).expect("parse static-PIE");
            assert_eq!(parsed.osabi, osabi);
            assert_eq!(
                (parsed.min_page, parsed.max_page, parsed.total_pages),
                (0, 0x3000, 3)
            );
            assert_eq!(parsed.entry_vaddr, 0x1000);
            assert_eq!(parsed.runtime_phdr(0x2000_0000), 0x2000_0040);
            assert_eq!(
                parsed.relocations,
                vec![
                    Relocation::Relative {
                        r_offset: 0x2100,
                        r_addend: 0x1040
                    },
                    Relocation::IRelative {
                        r_offset: 0x2108,
                        resolver_vaddr: 0x1080
                    },
                ]
            );
            assert_eq!(
                parsed.relro_page_span(0x2000_0000),
                Some(PageSpan {
                    base: 0x2000_2000,
                    pages: 1
                })
            );
        }
    }

    #[test]
    fn rejects_pt_interp_wx_and_unsupported_osabi() {
        assert_eq!(
            parse_linux_static_pie(&build_static_pie(ELFOSABI_GNU, true, false)),
            Err(ElfError::InterpreterRejected)
        );
        assert_eq!(
            parse_linux_static_pie(&build_static_pie(ELFOSABI_GNU, false, true)),
            Err(ElfError::WxViolation)
        );
        assert_eq!(
            parse_linux_static_pie(&build_static_pie(9, false, false)),
            Err(ElfError::UnsupportedOsAbi(9))
        );
    }

    #[test]
    fn builds_16_byte_aligned_sysv_stack_with_argv_envp_and_auxv() {
        let stack_top = 0x3001_0000u64;
        let aux = AuxvConfig {
            phdr: 0x2000_0040,
            phent: 56,
            phnum: 5,
            base: 0,
            entry: 0x2000_1000,
            random: [0xA5; 16],
        };
        let built = build_sysv_stack(
            stack_top,
            65_536,
            &["/work/hello", "--flag"],
            &["PATH=/bin", "HOME=/work"],
            &aux,
        )
        .expect("build stack");
        assert_eq!(built.initial_rsp % 16, 0);
        assert_eq!(built.initial_rsp + built.bytes.len() as u64, stack_top);
        let rd = |off: usize| u64::from_le_bytes(built.bytes[off..off + 8].try_into().unwrap());
        assert_eq!(rd(0), 2); // argc
        let argv0 = rd(8);
        assert_eq!(rd(24), 0); // argv NULL
        let env0 = rd(32);
        assert_eq!(rd(48), 0); // envp NULL
        let a0_off = (argv0 - built.initial_rsp) as usize;
        assert_eq!(&built.bytes[a0_off..a0_off + 12], b"/work/hello\0");
        let e0_off = (env0 - built.initial_rsp) as usize;
        assert_eq!(&built.bytes[e0_off..e0_off + 10], b"PATH=/bin\0");
        // Scan auxv for AT_ENTRY and AT_RANDOM pointing to 16 entropy bytes.
        let mut saw_entry = false;
        let mut saw_random = false;
        let mut off = 56;
        loop {
            let tag = rd(off);
            let val = rd(off + 8);
            off += 16;
            if tag == AT_ENTRY {
                assert_eq!(val, aux.entry);
                saw_entry = true;
            } else if tag == AT_RANDOM {
                assert_eq!(val, built.random_va);
                let ro = (val - built.initial_rsp) as usize;
                assert_eq!(&built.bytes[ro..ro + 16], &[0xA5; 16]);
                saw_random = true;
            } else if tag == AT_NULL {
                break;
            }
        }
        assert!(saw_entry && saw_random);
    }
}
