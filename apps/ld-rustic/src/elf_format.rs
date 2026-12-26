// SPDX-License-Identifier: Apache-2.0
//! Pure `#![forbid(unsafe_code)]` ELF64 dynamic-linking constants, SysV auxv parser,
//! hash functions, `PT_DYNAMIC` table decoder, and memory/segment primitives.
#![forbid(unsafe_code)]

use alloc::vec::Vec;

pub const PAGE_SIZE: u64 = 4096;
pub const EHDR_SIZE: usize = 64;
pub const PHDR_SIZE: usize = 56;
pub const DYN_SIZE: usize = 16;
pub const SYM_SIZE: usize = 24;
pub const RELA_SIZE: usize = 24;

pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;
pub const EM_X86_64: u16 = 62;

pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_INTERP: u32 = 3;
pub const PT_PHDR: u32 = 6;
pub const PT_GNU_RELRO: u32 = 0x6474_e552;

pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

pub const AT_NULL: u64 = 0;
pub const AT_PHDR: u64 = 3;
pub const AT_PHENT: u64 = 4;
pub const AT_PHNUM: u64 = 5;
pub const AT_PAGESZ: u64 = 6;
pub const AT_BASE: u64 = 7;
pub const AT_ENTRY: u64 = 9;

pub const DT_NULL: u64 = 0;
pub const DT_NEEDED: u64 = 1;
pub const DT_PLTRELSZ: u64 = 2;
pub const DT_HASH: u64 = 4;
pub const DT_STRTAB: u64 = 5;
pub const DT_SYMTAB: u64 = 6;
pub const DT_RELA: u64 = 7;
pub const DT_RELASZ: u64 = 8;
pub const DT_RELAENT: u64 = 9;
pub const DT_STRSZ: u64 = 10;
pub const DT_SYMENT: u64 = 11;
pub const DT_INIT: u64 = 12;
pub const DT_PLTREL: u64 = 20;
pub const DT_JMPREL: u64 = 23;
pub const DT_INIT_ARRAY: u64 = 25;
pub const DT_INIT_ARRAYSZ: u64 = 27;
pub const DT_GNU_HASH: u64 = 0x6fff_fef5;

pub const R_X86_64_NONE: u32 = 0;
pub const R_X86_64_64: u32 = 1;
pub const R_X86_64_GLOB_DAT: u32 = 6;
pub const R_X86_64_JUMP_SLOT: u32 = 7;
pub const R_X86_64_RELATIVE: u32 = 8;

pub const SHN_UNDEF: u16 = 0;
pub const STB_GLOBAL: u8 = 1;
pub const STB_WEAK: u8 = 2;

pub const MAX_OBJECTS: usize = 16;
pub(crate) const MAX_PHDRS: usize = 64;
const MAX_DYN_ENTRIES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkError {
    InvalidAuxv,
    InvalidHeader,
    InvalidPhdr,
    WxViolation,
    SegmentBounds,
    InvalidDynamic,
    MemoryFault,
    TooManyObjects,
    InvalidSoname,
    LibraryNotFound,
    UnsupportedRelocation(u32),
    InvalidRelocationTarget,
    UnresolvedSymbol,
    BudgetExceeded,
    AllocationFailed,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuxvInfo {
    pub phdr: u64,
    pub phent: u64,
    pub phnum: u64,
    pub pagesz: u64,
    pub base: u64,
    pub entry: u64,
}

/// Parses `(tag, val)` pairs terminated by `AT_NULL` into [`AuxvInfo`].
pub fn parse_auxv(words: &[u64]) -> Option<AuxvInfo> {
    let mut info = AuxvInfo::default();
    let mut saw_null = false;
    for &[tag, val] in words.as_chunks::<2>().0 {
        match tag {
            AT_NULL => {
                saw_null = true;
                break;
            }
            AT_PHDR => info.phdr = val,
            AT_PHENT => info.phent = val,
            AT_PHNUM => info.phnum = val,
            AT_PAGESZ => info.pagesz = val,
            AT_BASE => info.base = val,
            AT_ENTRY => info.entry = val,
            _ => {}
        }
    }
    if !saw_null || info.phdr == 0 || info.entry == 0 {
        return None;
    }
    if info.phent != PHDR_SIZE as u64 || info.phnum == 0 || info.phnum > MAX_PHDRS as u64 {
        return None;
    }
    if info.pagesz == 0 {
        info.pagesz = PAGE_SIZE;
    } else if info.pagesz != PAGE_SIZE {
        return None;
    }
    Some(info)
}

/// Parses a SysV x86_64 initial stack `[argc, argv..., 0, envp..., 0, auxv...]` into [`AuxvInfo`].
pub fn parse_sysv_stack_auxv(stack: &[u64]) -> Option<AuxvInfo> {
    let argc = usize::try_from(*stack.first()?).ok()?;
    if argc > 64 {
        return None;
    }
    let argv_null = 1usize.checked_add(argc)?;
    if *stack.get(argv_null)? != 0 {
        return None;
    }
    let mut idx = argv_null + 1;
    let mut env_count = 0usize;
    while *stack.get(idx)? != 0 {
        idx += 1;
        env_count += 1;
        if env_count > 64 {
            return None;
        }
    }
    parse_auxv(stack.get(idx + 1..)?)
}

/// GNU `.gnu.hash` djb2 hash (`h = h * 33 + c`).
pub const fn gnu_hash(name: &[u8]) -> u32 {
    let mut h: u32 = 5381;
    let mut i = 0;
    while i < name.len() {
        h = h.wrapping_mul(33).wrapping_add(name[i] as u32);
        i += 1;
    }
    h
}

/// SysV `.hash` ELF hash function.
pub const fn elf_hash(name: &[u8]) -> u32 {
    let mut h: u32 = 0;
    let mut i = 0;
    while i < name.len() {
        h = (h << 4).wrapping_add(name[i] as u32);
        let g = h & 0xf000_0000;
        if g != 0 {
            h ^= g >> 24;
        }
        h &= !g;
        i += 1;
    }
    h
}

/// Abstract memory access boundary for live Ring-3 memory or host mock buffers.
pub trait MemoryAccess {
    fn read_bytes(&self, addr: u64, out: &mut [u8]) -> bool;
    fn write_bytes(&mut self, addr: u64, data: &[u8]) -> bool;
    fn write_u64(&mut self, addr: u64, val: u64) -> bool {
        self.write_bytes(addr, &val.to_le_bytes())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageSpan {
    pub base: u64,
    pub pages: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MappedSegment {
    pub vaddr: u64,
    pub memsz: u64,
    pub start_page: u64,
    pub pages: u64,
    pub writable: bool,
    pub executable: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DynTable {
    pub needed_offsets: Vec<u64>,
    pub strtab: u64,
    pub strsz: u64,
    pub symtab: u64,
    pub syment: u64,
    pub rela: u64,
    pub relasz: u64,
    pub relaent: u64,
    pub jmprel: u64,
    pub pltrelsz: u64,
    pub pltrel: u64,
    pub hash: u64,
    pub gnu_hash: u64,
    pub init: u64,
    pub init_array: u64,
    pub init_arraysz: u64,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Phdr {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ElfSym {
    pub st_name: u32,
    pub st_info: u8,
    pub st_shndx: u16,
    pub st_value: u64,
}

impl ElfSym {
    pub(crate) fn bind(self) -> u8 {
        self.st_info >> 4
    }

    pub(crate) fn is_exported_defined(self) -> bool {
        self.st_shndx != SHN_UNDEF && matches!(self.bind(), STB_GLOBAL | STB_WEAK)
    }
}

pub(crate) fn rd_u16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}
pub(crate) fn rd_u32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}
pub(crate) fn rd_u64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}
pub(crate) fn mem_u32(mem: &impl MemoryAccess, addr: u64) -> Option<u32> {
    let mut b = [0u8; 4];
    mem.read_bytes(addr, &mut b).then(|| u32::from_le_bytes(b))
}
pub(crate) fn mem_u64(mem: &impl MemoryAccess, addr: u64) -> Option<u64> {
    let mut b = [0u8; 8];
    mem.read_bytes(addr, &mut b).then(|| u64::from_le_bytes(b))
}

pub(crate) fn parse_phdr(raw: &[u8]) -> Option<Phdr> {
    if raw.len() < PHDR_SIZE {
        return None;
    }
    Some(Phdr {
        p_type: rd_u32(raw, 0)?,
        p_flags: rd_u32(raw, 4)?,
        p_offset: rd_u64(raw, 8)?,
        p_vaddr: rd_u64(raw, 16)?,
        p_filesz: rd_u64(raw, 32)?,
        p_memsz: rd_u64(raw, 40)?,
    })
}

pub(crate) fn validate_soname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 96
        && !s.contains("..")
        && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

pub(crate) fn compute_relro_span(
    relro: Option<(u64, u64)>,
    load_bias: u64,
    segments: &[MappedSegment],
) -> Option<PageSpan> {
    let (raw_vaddr, memsz) = relro?;
    if memsz == 0 {
        return None;
    }
    let start = load_bias.wrapping_add(raw_vaddr);
    let end = start.checked_add(memsz)?;
    let start_page = start & !(PAGE_SIZE - 1);
    let end_full_page = end & !(PAGE_SIZE - 1);
    if end_full_page <= start_page {
        return None;
    }
    let in_rw = segments.iter().any(|s| {
        let s_end = s
            .start_page
            .saturating_add(s.pages.saturating_mul(PAGE_SIZE));
        s.writable && !s.executable && start_page >= s.start_page && end_full_page <= s_end
    });
    in_rw.then_some(PageSpan {
        base: start_page,
        pages: (end_full_page - start_page) / PAGE_SIZE,
    })
}

impl DynTable {
    /// Decodes `Elf64_Dyn` entries from mapped memory at `dyn_vaddr`.
    pub fn parse(
        mem: &impl MemoryAccess,
        dyn_vaddr: u64,
        dyn_memsz: u64,
    ) -> Result<Self, LinkError> {
        let max_entries = ((dyn_memsz as usize) / DYN_SIZE).min(MAX_DYN_ENTRIES);
        let mut table = Self::default();
        for i in 0..max_entries {
            let entry_addr = dyn_vaddr
                .checked_add((i * DYN_SIZE) as u64)
                .ok_or(LinkError::InvalidDynamic)?;
            let mut raw = [0u8; DYN_SIZE];
            if !mem.read_bytes(entry_addr, &mut raw) {
                return Err(LinkError::MemoryFault);
            }
            let tag = rd_u64(&raw, 0).ok_or(LinkError::InvalidDynamic)?;
            let val = rd_u64(&raw, 8).ok_or(LinkError::InvalidDynamic)?;
            match tag {
                DT_NULL => break,
                DT_NEEDED => table.needed_offsets.push(val),
                DT_PLTRELSZ => table.pltrelsz = val,
                DT_HASH => table.hash = val,
                DT_STRTAB => table.strtab = val,
                DT_SYMTAB => table.symtab = val,
                DT_RELA => table.rela = val,
                DT_RELASZ => table.relasz = val,
                DT_RELAENT => table.relaent = val,
                DT_STRSZ => table.strsz = val,
                DT_SYMENT => table.syment = val,
                DT_INIT => table.init = val,
                DT_PLTREL => table.pltrel = val,
                DT_JMPREL => table.jmprel = val,
                DT_INIT_ARRAY => table.init_array = val,
                DT_INIT_ARRAYSZ => table.init_arraysz = val,
                DT_GNU_HASH => table.gnu_hash = val,
                _ => {}
            }
        }
        if (table.syment != 0 && table.syment != SYM_SIZE as u64)
            || (table.relaent != 0 && table.relaent != RELA_SIZE as u64)
            || (table.pltrel != 0 && table.pltrel != DT_RELA)
        {
            return Err(LinkError::InvalidDynamic);
        }
        Ok(table)
    }
}

pub(crate) struct ParsedLayout {
    pub segments: Vec<MappedSegment>,
    pub rx_spans: Vec<PageSpan>,
    pub ro_spans: Vec<PageSpan>,
    pub relro_span: Option<PageSpan>,
    pub dyn_table: Option<DynTable>,
}

pub(crate) fn parse_et_dyn_image(
    elf: &[u8],
    max_pages: u64,
) -> Result<(Vec<Phdr>, u64, u64), LinkError> {
    if elf.len() < EHDR_SIZE
        || elf[0..4] != [0x7f, b'E', b'L', b'F']
        || elf[4..7] != [2, 1, 1]
        || rd_u16(elf, 16) != Some(ET_DYN)
        || rd_u16(elf, 18) != Some(EM_X86_64)
        || rd_u16(elf, 54) != Some(PHDR_SIZE as u16)
    {
        return Err(LinkError::InvalidHeader);
    }
    let e_phoff = usize::try_from(rd_u64(elf, 32).ok_or(LinkError::InvalidHeader)?)
        .map_err(|_| LinkError::InvalidHeader)?;
    let e_phnum = rd_u16(elf, 56).ok_or(LinkError::InvalidHeader)? as usize;
    if e_phnum == 0 || e_phnum > MAX_PHDRS {
        return Err(LinkError::InvalidHeader);
    }
    let mut phdrs = Vec::with_capacity(e_phnum);
    let (mut min_v, mut max_v) = (u64::MAX, 0u64);
    for i in 0..e_phnum {
        let off = e_phoff
            .checked_add(i.checked_mul(PHDR_SIZE).ok_or(LinkError::InvalidPhdr)?)
            .ok_or(LinkError::InvalidPhdr)?;
        let ph = parse_phdr(
            elf.get(off..off + PHDR_SIZE)
                .ok_or(LinkError::InvalidPhdr)?,
        )
        .ok_or(LinkError::InvalidPhdr)?;
        if ph.p_type == PT_LOAD && ph.p_memsz > 0 {
            if (ph.p_flags & PF_W) != 0 && (ph.p_flags & PF_X) != 0 {
                return Err(LinkError::WxViolation);
            }
            if ph.p_filesz > ph.p_memsz
                || ph
                    .p_offset
                    .checked_add(ph.p_filesz)
                    .is_none_or(|e| e > elf.len() as u64)
            {
                return Err(LinkError::SegmentBounds);
            }
            min_v = min_v.min(ph.p_vaddr & !(PAGE_SIZE - 1));
            let end = ph
                .p_vaddr
                .checked_add(ph.p_memsz)
                .and_then(|v| v.checked_add(PAGE_SIZE - 1))
                .ok_or(LinkError::SegmentBounds)?
                & !(PAGE_SIZE - 1);
            max_v = max_v.max(end);
        }
        phdrs.push(ph);
    }
    if min_v >= max_v {
        return Err(LinkError::SegmentBounds);
    }
    let total_pages = (max_v - min_v) / PAGE_SIZE;
    if total_pages == 0 || total_pages > max_pages {
        return Err(LinkError::BudgetExceeded);
    }
    Ok((phdrs, min_v, total_pages))
}

pub(crate) fn layout_from_phdrs(
    load_bias: u64,
    phdrs: &[Phdr],
    mem: &impl MemoryAccess,
) -> Result<ParsedLayout, LinkError> {
    let (mut segments, mut rx_spans, mut ro_spans) = (Vec::new(), Vec::new(), Vec::new());
    let (mut dyn_phdr, mut relro_raw) = (None, None);
    for ph in phdrs {
        match ph.p_type {
            PT_LOAD if ph.p_memsz > 0 => {
                let (w, x) = ((ph.p_flags & PF_W) != 0, (ph.p_flags & PF_X) != 0);
                if w && x {
                    return Err(LinkError::WxViolation);
                }
                let vaddr = load_bias.wrapping_add(ph.p_vaddr);
                let sp = vaddr & !(PAGE_SIZE - 1);
                let ep = vaddr
                    .checked_add(ph.p_memsz)
                    .and_then(|v| v.checked_add(PAGE_SIZE - 1))
                    .ok_or(LinkError::SegmentBounds)?
                    & !(PAGE_SIZE - 1);
                let pages = (ep - sp) / PAGE_SIZE;
                segments.push(MappedSegment {
                    vaddr,
                    memsz: ph.p_memsz,
                    start_page: sp,
                    pages,
                    writable: w,
                    executable: x,
                });
                if pages > 0 && x {
                    rx_spans.push(PageSpan { base: sp, pages });
                } else if pages > 0 && !w {
                    ro_spans.push(PageSpan { base: sp, pages });
                }
            }
            PT_DYNAMIC => dyn_phdr = Some((load_bias.wrapping_add(ph.p_vaddr), ph.p_memsz)),
            PT_GNU_RELRO => relro_raw = Some((ph.p_vaddr, ph.p_memsz)),
            _ => {}
        }
    }
    for w in segments.iter().filter(|s| s.writable) {
        let w_end = w.start_page + w.pages * PAGE_SIZE;
        for x in segments.iter().filter(|s| s.executable) {
            if w.start_page < x.start_page + x.pages * PAGE_SIZE && x.start_page < w_end {
                return Err(LinkError::WxViolation);
            }
        }
    }
    let relro_span = compute_relro_span(relro_raw, load_bias, &segments);
    let dyn_table = match dyn_phdr {
        Some((addr, sz)) if sz > 0 => Some(DynTable::parse(mem, addr, sz)?),
        _ => None,
    };
    Ok(ParsedLayout {
        segments,
        rx_spans,
        ro_spans,
        relro_span,
        dyn_table,
    })
}

pub(crate) fn copy_load_segments(
    elf: &[u8],
    phdrs: &[Phdr],
    load_bias: u64,
    mem: &mut impl MemoryAccess,
) -> Result<(), LinkError> {
    for ph in phdrs
        .iter()
        .filter(|p| p.p_type == PT_LOAD && p.p_memsz > 0)
    {
        let dst = load_bias.wrapping_add(ph.p_vaddr);
        if ph.p_filesz > 0
            && !mem.write_bytes(
                dst,
                &elf[ph.p_offset as usize..(ph.p_offset + ph.p_filesz) as usize],
            )
        {
            return Err(LinkError::MemoryFault);
        }
        if ph.p_memsz > ph.p_filesz {
            let mut rem = (ph.p_memsz - ph.p_filesz) as usize;
            let mut cur = dst.wrapping_add(ph.p_filesz);
            let zeros = alloc::vec![0u8; rem.min(PAGE_SIZE as usize)];
            while rem > 0 {
                let n = rem.min(zeros.len());
                if !mem.write_bytes(cur, &zeros[..n]) {
                    return Err(LinkError::MemoryFault);
                }
                cur = cur.wrapping_add(n as u64);
                rem -= n;
            }
        }
    }
    Ok(())
}
