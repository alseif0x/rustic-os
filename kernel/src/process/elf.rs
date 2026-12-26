// SPDX-License-Identifier: Apache-2.0
//! Bounded ELF64 loader supporting static `ET_EXEC`, position-independent `ET_DYN`
//! (`PT_DYNAMIC` / `R_X86_64_RELATIVE`), dynamically linked executables (`PT_INTERP` /
//! `PT_PHDR` / `PT_GNU_RELRO`), and `PT_TLS` thread-local templates.
//!
//! Decodes untrusted ELF bytes without aligned pointer casts, strictly preserving
//! W^X, non-overlapping page ranges, and heap/stack window boundaries.
use alloc::vec::Vec;

use crate::memory::PAGE_SIZE;
use crate::process::heap;

pub const MAX_SEGMENTS: usize = 8;
/// Maximum ELF64 image size admitted (128 MiB, Gate G2 large-PIE budget).
pub const MAX_BYTES: usize = 128 * 1024 * 1024;
/// Maximum virtual pages mapped by one ELF64 image (128 MiB = 32,768 pages).
pub const MAX_PAGES: u64 = 32_768;
pub const STACK_TOP: u64 = 0x8000_0000;
pub const STACK_PAGES: u64 = 16;
pub const STACK_GUARD: u64 = STACK_TOP - (STACK_PAGES + 1) * PAGE_SIZE;

/// Canonical base of the `ET_DYN` PIE ASLR band (32 MiB, strictly above the null guard
/// and well below `heap::WINDOW_BASE` at `0x1000_0000`).
pub const PIE_LOAD_BASE: u64 = 0x0200_0000;
/// Number of 4 KiB page slots randomized for `ET_DYN` PIE ASLR (`16_384` pages = 64 MiB band
/// `0x0200_0000..0x0600_0000`, leaving 160 MiB below `heap::WINDOW_BASE` for large PIEs).
pub const PIE_ASLR_SLOTS: u64 = 16_384;
/// Canonical base of the dynamic linker (`PT_INTERP`) ASLR band (160 MiB, disjoint from
/// `PIE_LOAD_BASE..0x0600_0000` and strictly below `heap::WINDOW_BASE` at `0x1000_0000`).
pub const INTERP_LOAD_BASE: u64 = 0x0A00_0000;
/// Number of 4 KiB page slots randomized for dynamic interpreter ASLR (`2_048` pages = 8 MiB
/// band `0x0A00_0000..0x0A80_0000`).
pub const INTERP_ASLR_SLOTS: u64 = 2_048;
/// Maximum byte length admitted for a `PT_INTERP` path (including optional trailing NUL).
pub const MAX_INTERP_BYTES: usize = 128;
/// Maximum downward 4 KiB page jitter applied to the main user stack for ASLR (`64` pages = 256 KiB).
pub const STACK_ASLR_MAX_PAGES: u64 = 64;
/// Maximum `PT_TLS` per-thread memory template size (16 KiB, fits cleanly at
/// the top of a 64 KiB thread stack alongside its 16-byte Variant-II TCB).
pub const MAX_TLS_BYTES: usize = 16 * 1024;
/// Maximum `R_X86_64_RELATIVE` relocation entries admitted per PIE executable.
pub const MAX_RELOCATIONS: usize = 65_536;

/// Program header type for a dynamically linked ELF64 interpreter path.
pub const PT_INTERP: u64 = 3;

/// Standard SysV x86_64 Auxiliary Vector tags passed on the initial user stack.
pub const AT_NULL: u64 = 0;
pub const AT_PHDR: u64 = 3;
pub const AT_PHENT: u64 = 4;
pub const AT_PHNUM: u64 = 5;
pub const AT_PAGESZ: u64 = 6;
pub const AT_BASE: u64 = 7;
pub const AT_ENTRY: u64 = 9;

const ET_EXEC: u64 = 2;
const ET_DYN: u64 = 3;

const PT_NULL: u64 = 0;
const PT_LOAD: u64 = 1;
const PT_DYNAMIC: u64 = 2;
const PT_NOTE: u64 = 4;
const PT_PHDR: u64 = 6;
const PT_TLS: u64 = 7;
const PT_GNU_EH_FRAME: u64 = 0x6474_e550;
const PT_GNU_STACK: u64 = 0x6474_e551;
const PT_GNU_RELRO: u64 = 0x6474_e552;
const PT_GNU_PROPERTY: u64 = 0x6474_e553;

const DT_NULL: u64 = 0;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_RELAENT: u64 = 9;
const ELF64_RELA_SIZE: u64 = 24;
const R_X86_64_RELATIVE: u32 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Header,
    Bounds,
    Unsupported,
    Segment,
    Overlap,
    Budget,
    Entry,
    Relocation,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Segment {
    pub address: u64,
    pub memory_size: u64,
    pub offset: usize,
    pub file_size: usize,
    pub writable: bool,
    pub executable: bool,
}

impl Segment {
    pub fn start_page(self) -> u64 {
        self.address & !(PAGE_SIZE - 1)
    }
    pub fn end_page(self) -> u64 {
        (self.address + self.memory_size + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
    }
}

/// Validated `PT_TLS` initial thread-local storage template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsSegment {
    pub offset: usize,
    pub file_size: usize,
    pub memory_size: usize,
    pub align: usize,
}

impl TlsSegment {
    /// Returns the total byte span reserved below the Variant-II TCB self-pointer
    /// (`memsz` rounded up to `align.max(16)`).
    pub fn aligned_size(self) -> usize {
        let a = self.align.max(16);
        (self.memory_size + a - 1) & !(a - 1)
    }
}

/// Validated 64-bit `R_X86_64_RELATIVE` patch to apply inside a writable `PT_LOAD` page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Relocation {
    pub target_vaddr: u64,
    pub value: u64,
}

#[derive(Debug)]
pub struct Image<'a> {
    bytes: &'a [u8],
    is_pie: bool,
    load_bias: u64,
    entry: u64,
    segments: [Segment; MAX_SEGMENTS],
    count: usize,
    tls: Option<TlsSegment>,
    relocations: Vec<Relocation>,
    interp: Option<&'a str>,
    phdr_vaddr: u64,
    phnum: u16,
    relro: Option<(u64, u64)>,
}

fn number(bytes: &[u8], at: usize, size: usize) -> Result<u64, Error> {
    let end = at.checked_add(size).ok_or(Error::Bounds)?;
    let field = bytes.get(at..end).ok_or(Error::Bounds)?;
    Ok(field
        .iter()
        .enumerate()
        .fold(0, |n, (i, b)| n | (u64::from(*b) << (i * 8))))
}

/// Translates a link-time virtual address range `[raw_vaddr, raw_vaddr + byte_len)`
/// to a file byte slice using the parsed `PT_LOAD` segments (removing `load_bias`).
fn resolve_file_range(
    segments: &[Segment],
    load_bias: u64,
    raw_vaddr: u64,
    byte_len: usize,
) -> Result<usize, Error> {
    let biased = raw_vaddr.checked_add(load_bias).ok_or(Error::Relocation)?;
    let biased_end = biased
        .checked_add(byte_len as u64)
        .ok_or(Error::Relocation)?;
    for seg in segments {
        let seg_file_end = seg
            .address
            .checked_add(seg.file_size as u64)
            .ok_or(Error::Bounds)?;
        if biased >= seg.address && biased_end <= seg_file_end {
            let delta = (biased - seg.address) as usize;
            return seg.offset.checked_add(delta).ok_or(Error::Bounds);
        }
    }
    Err(Error::Relocation)
}

fn parse_dynamic_relas(
    bytes: &[u8],
    dyn_offset: usize,
    dyn_filesz: usize,
    segments: &[Segment],
    load_bias: u64,
) -> Result<Vec<Relocation>, Error> {
    if dyn_filesz == 0 || !dyn_filesz.is_multiple_of(16) {
        return Err(Error::Relocation);
    }
    let dyn_end = dyn_offset.checked_add(dyn_filesz).ok_or(Error::Bounds)?;
    if dyn_end > bytes.len() {
        return Err(Error::Bounds);
    }

    let mut rela_vaddr: Option<u64> = None;
    let mut rela_size: Option<u64> = None;
    let mut rela_ent: Option<u64> = None;

    let mut pos = dyn_offset;
    while pos < dyn_end {
        let tag = number(bytes, pos, 8)?;
        let val = number(bytes, pos + 8, 8)?;
        pos += 16;
        match tag {
            DT_NULL => break,
            DT_RELA => rela_vaddr = Some(val),
            DT_RELASZ => rela_size = Some(val),
            DT_RELAENT => rela_ent = Some(val),
            _ => {}
        }
    }

    let (Some(rela_vaddr), Some(rela_size)) = (rela_vaddr, rela_size) else {
        if rela_vaddr.is_some() || rela_size.is_some() {
            return Err(Error::Relocation);
        }
        return Ok(Vec::new());
    };
    if rela_size == 0 {
        return Ok(Vec::new());
    }
    if rela_ent.is_some_and(|ent| ent != ELF64_RELA_SIZE)
        || !rela_size.is_multiple_of(ELF64_RELA_SIZE)
    {
        return Err(Error::Relocation);
    }
    let count = usize::try_from(rela_size / ELF64_RELA_SIZE).map_err(|_| Error::Budget)?;
    if count > MAX_RELOCATIONS {
        return Err(Error::Budget);
    }
    let table_len = usize::try_from(rela_size).map_err(|_| Error::Bounds)?;
    let table_off = resolve_file_range(segments, load_bias, rela_vaddr, table_len)?;
    if table_off
        .checked_add(table_len)
        .is_none_or(|end| end > bytes.len())
    {
        return Err(Error::Bounds);
    }

    let mut relocs = Vec::with_capacity(count);
    for i in 0..count {
        let at = table_off + i * (ELF64_RELA_SIZE as usize);
        let r_offset = number(bytes, at, 8)?;
        let r_info = number(bytes, at + 8, 8)?;
        let r_addend = number(bytes, at + 16, 8)? as i64;
        let r_type = (r_info & 0xffff_ffff) as u32;
        let r_sym = r_info >> 32;
        if r_type != R_X86_64_RELATIVE || r_sym != 0 {
            return Err(Error::Unsupported);
        }
        let target_vaddr = load_bias.checked_add(r_offset).ok_or(Error::Relocation)?;
        let target_end = target_vaddr.checked_add(8).ok_or(Error::Relocation)?;
        // Enforce W^X: relocation target must lie strictly within a writable, non-executable PT_LOAD.
        let inside_rw = segments.iter().any(|seg| {
            seg.writable
                && !seg.executable
                && target_vaddr >= seg.address
                && seg
                    .address
                    .checked_add(seg.memory_size)
                    .is_some_and(|seg_end| target_end <= seg_end)
        });
        if !inside_rw {
            return Err(Error::Relocation);
        }
        let value = load_bias.wrapping_add(r_addend as u64);
        // Relocated value must resolve inside the loaded image's mapped virtual address range.
        let value_in_image = segments.iter().any(|seg| {
            seg.address
                .checked_add(seg.memory_size)
                .is_some_and(|seg_end| value >= seg.address && value <= seg_end)
        });
        if !value_in_image {
            return Err(Error::Relocation);
        }
        relocs.push(Relocation {
            target_vaddr,
            value,
        });
    }
    Ok(relocs)
}

impl<'a> Image<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        Self::parse_with_limits(bytes, MAX_BYTES, MAX_PAGES)
    }

    /// Parses and validates an ELF64 executable against caller-specified byte and page caps
    /// using the canonical [`PIE_LOAD_BASE`] for `ET_DYN` images.
    pub fn parse_with_limits(
        bytes: &'a [u8],
        max_bytes: usize,
        max_pages: u64,
    ) -> Result<Self, Error> {
        Self::parse_with_bias(bytes, max_bytes, max_pages, PIE_LOAD_BASE)
    }

    /// Parses and validates an ELF64 executable using an explicit page-aligned `pie_bias`
    /// for `ET_DYN` PIE ASLR (ignored for fixed-address `ET_EXEC` binaries).
    pub fn parse_with_bias(
        bytes: &'a [u8],
        max_bytes: usize,
        max_pages: u64,
        pie_bias: u64,
    ) -> Result<Self, Error> {
        Self::parse_inner(
            bytes,
            max_bytes,
            max_pages,
            pie_bias,
            PIE_LOAD_BASE..PIE_LOAD_BASE + PIE_ASLR_SLOTS * PAGE_SIZE,
            true,
        )
    }

    /// Parses and validates a userspace dynamic linker (`PT_INTERP`) image.
    ///
    /// Supports both fixed-address `ET_EXEC` and relocatable `ET_DYN` interpreters within
    /// `INTERP_LOAD_BASE..INTERP_LOAD_BASE + INTERP_ASLR_SLOTS * PAGE_SIZE`, and strictly
    /// rejects interpreters that themselves declare `PT_INTERP`.
    pub fn parse_interpreter_with_bias(
        bytes: &'a [u8],
        max_bytes: usize,
        max_pages: u64,
        interp_bias: u64,
    ) -> Result<Self, Error> {
        Self::parse_inner(
            bytes,
            max_bytes,
            max_pages,
            interp_bias,
            INTERP_LOAD_BASE..INTERP_LOAD_BASE + INTERP_ASLR_SLOTS * PAGE_SIZE,
            false,
        )
    }

    fn parse_inner(
        bytes: &'a [u8],
        max_bytes: usize,
        max_pages: u64,
        dyn_bias: u64,
        bias_range: core::ops::Range<u64>,
        allow_interp: bool,
    ) -> Result<Self, Error> {
        if bytes.len() < 64
            || bytes.len() > max_bytes.min(MAX_BYTES)
            || bytes.get(..9) != Some(b"\x7fELF\x02\x01\x01\x00\x00")
            || bytes[9..16].iter().any(|b| *b != 0)
            || number(bytes, 18, 2)? != 62
            || number(bytes, 20, 4)? != 1
            || number(bytes, 48, 4)? != 0
            || number(bytes, 52, 2)? != 64
            || number(bytes, 54, 2)? != 56
        {
            return Err(Error::Header);
        }
        let e_type = number(bytes, 16, 2)?;
        let (is_pie, load_bias) = match e_type {
            ET_EXEC => (false, 0u64),
            ET_DYN => {
                if !dyn_bias.is_multiple_of(PAGE_SIZE) || !bias_range.contains(&dyn_bias) {
                    return Err(Error::Segment);
                }
                (true, dyn_bias)
            }
            _ => return Err(Error::Header),
        };
        let offset = usize::try_from(number(bytes, 32, 8)?).map_err(|_| Error::Bounds)?;
        let count = number(bytes, 56, 2)? as usize;
        if !(1..=16).contains(&count) {
            return Err(Error::Budget);
        }
        if offset < 64
            || offset
                .checked_add(count * 56)
                .is_none_or(|n| n > bytes.len())
        {
            return Err(Error::Bounds);
        }
        let raw_entry = number(bytes, 24, 8)?;
        let entry = raw_entry.checked_add(load_bias).ok_or(Error::Entry)?;
        let mut image = Self {
            bytes,
            is_pie,
            load_bias,
            entry,
            segments: [Segment::default(); MAX_SEGMENTS],
            count: 0,
            tls: None,
            relocations: Vec::new(),
            interp: None,
            phdr_vaddr: 0,
            phnum: count as u16,
            relro: None,
        };
        let mut pages = STACK_PAGES;
        let mut previous_end = PAGE_SIZE;
        let mut dynamic_span: Option<(usize, usize)> = None;
        let mut pt_phdr_vaddr: Option<u64> = None;
        let mut relro_span: Option<(u64, u64)> = None;

        for index in 0..count {
            let at = offset + index * 56;
            let p_type = number(bytes, at, 4)?;
            let flags = number(bytes, at + 4, 4)?;
            let file_offset = number(bytes, at + 8, 8)?;
            let raw_address = number(bytes, at + 16, 8)?;
            let file_size = number(bytes, at + 32, 8)?;
            let memory_size = number(bytes, at + 40, 8)?;
            let alignment = number(bytes, at + 48, 8)?;

            match p_type {
                PT_NULL | PT_NOTE | PT_GNU_EH_FRAME | PT_GNU_PROPERTY => continue,
                PT_PHDR => {
                    if pt_phdr_vaddr.is_some() {
                        return Err(Error::Segment);
                    }
                    pt_phdr_vaddr = Some(raw_address.checked_add(load_bias).ok_or(Error::Bounds)?);
                    continue;
                }
                PT_GNU_RELRO => {
                    if relro_span.is_some() {
                        return Err(Error::Segment);
                    }
                    relro_span = Some((raw_address, memory_size));
                    continue;
                }
                PT_INTERP => {
                    if !allow_interp {
                        return Err(Error::Unsupported);
                    }
                    if image.interp.is_some() {
                        return Err(Error::Segment);
                    }
                    let len = usize::try_from(file_size).map_err(|_| Error::Bounds)?;
                    if !(1..=MAX_INTERP_BYTES).contains(&len) {
                        return Err(Error::Segment);
                    }
                    let off = usize::try_from(file_offset).map_err(|_| Error::Bounds)?;
                    let raw = off
                        .checked_add(len)
                        .and_then(|end| bytes.get(off..end))
                        .ok_or(Error::Bounds)?;
                    let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
                    if trimmed.is_empty() || trimmed.contains(&0) {
                        return Err(Error::Segment);
                    }
                    let path = core::str::from_utf8(trimmed).map_err(|_| Error::Segment)?;
                    if !path.starts_with('/') {
                        return Err(Error::Segment);
                    }
                    image.interp = Some(path);
                    continue;
                }
                PT_GNU_STACK => {
                    // Reject executable stacks (PF_X = 1) unconditionally.
                    if flags & 1 != 0 {
                        return Err(Error::Segment);
                    }
                    continue;
                }
                PT_DYNAMIC => {
                    if dynamic_span.is_some() {
                        return Err(Error::Unsupported);
                    }
                    let off = usize::try_from(file_offset).map_err(|_| Error::Bounds)?;
                    let len = usize::try_from(file_size).map_err(|_| Error::Bounds)?;
                    if off.checked_add(len).is_none_or(|end| end > bytes.len()) {
                        return Err(Error::Bounds);
                    }
                    dynamic_span = Some((off, len));
                    continue;
                }
                PT_TLS => {
                    if image.tls.is_some() {
                        return Err(Error::Segment);
                    }
                    if memory_size == 0 || file_size > memory_size {
                        return Err(Error::Segment);
                    }
                    let memsz = usize::try_from(memory_size).map_err(|_| Error::Budget)?;
                    let filesz = usize::try_from(file_size).map_err(|_| Error::Budget)?;
                    let align = usize::try_from(alignment.max(1)).map_err(|_| Error::Segment)?;
                    if memsz > MAX_TLS_BYTES
                        || !align.is_power_of_two()
                        || align > PAGE_SIZE as usize
                    {
                        return Err(Error::Segment);
                    }
                    let off = usize::try_from(file_offset).map_err(|_| Error::Bounds)?;
                    if off.checked_add(filesz).is_none_or(|end| end > bytes.len()) {
                        return Err(Error::Bounds);
                    }
                    image.tls = Some(TlsSegment {
                        offset: off,
                        file_size: filesz,
                        memory_size: memsz,
                        align,
                    });
                    continue;
                }
                PT_LOAD => {}
                _ => return Err(Error::Unsupported),
            }

            let address = raw_address.checked_add(load_bias).ok_or(Error::Bounds)?;
            let end = address.checked_add(memory_size).ok_or(Error::Bounds)?;
            if !matches!(flags, 4..=6)
                || memory_size == 0
                || file_size > memory_size
                || address < PAGE_SIZE
                || end > STACK_GUARD
                || file_offset % PAGE_SIZE != address % PAGE_SIZE
                || (alignment > 1
                    && (!alignment.is_power_of_two()
                        || raw_address % alignment != file_offset % alignment))
            {
                return Err(Error::Segment);
            }
            if file_offset
                .checked_add(file_size)
                .is_none_or(|end| end > bytes.len() as u64)
            {
                return Err(Error::Bounds);
            }
            let segment = Segment {
                address,
                memory_size,
                offset: file_offset as usize,
                file_size: file_size as usize,
                writable: flags & 2 != 0,
                executable: flags & 1 != 0,
            };
            // The heap window belongs to the runtime allocator, not to the image.
            if segment.start_page() < heap::WINDOW_END && segment.end_page() > heap::WINDOW_BASE {
                return Err(Error::Segment);
            }
            if segment.start_page() < previous_end {
                return Err(Error::Overlap);
            }
            previous_end = segment.end_page();
            pages += (segment.end_page() - segment.start_page()) / PAGE_SIZE;
            if pages > max_pages.min(MAX_PAGES) || image.count == MAX_SEGMENTS {
                return Err(Error::Budget);
            }
            image.segments[image.count] = segment;
            image.count += 1;
        }

        // Resolve program header virtual address: explicit `PT_PHDR` first, else compute
        // from the `PT_LOAD` segment covering `e_phoff..e_phoff + e_phnum * 56`, else `0`.
        image.phdr_vaddr = if let Some(vaddr) = pt_phdr_vaddr {
            vaddr
        } else {
            let phdr_end = offset + count * 56;
            image
                .segments()
                .iter()
                .find_map(|seg| {
                    let seg_file_end = seg.offset.checked_add(seg.file_size)?;
                    if offset >= seg.offset && phdr_end <= seg_file_end {
                        seg.address.checked_add((offset - seg.offset) as u64)
                    } else {
                        None
                    }
                })
                .unwrap_or(0)
        };

        // Validate and clamp `PT_GNU_RELRO` to full page boundaries inside a writable `PT_LOAD`.
        if let Some((raw_vaddr, memsz)) = relro_span
            && memsz > 0
        {
            let relro_start = raw_vaddr.checked_add(load_bias).ok_or(Error::Segment)?;
            let relro_end = relro_start.checked_add(memsz).ok_or(Error::Segment)?;
            let start_page = relro_start & !(PAGE_SIZE - 1);
            let end_full_page = relro_end & !(PAGE_SIZE - 1);
            let in_rw = image.segments().iter().any(|seg| {
                seg.writable
                    && !seg.executable
                    && relro_start >= seg.address
                    && relro_end <= seg.end_page()
                    && start_page >= seg.start_page()
                    && end_full_page <= seg.end_page()
            });
            if !in_rw {
                return Err(Error::Segment);
            }
            if end_full_page > start_page {
                image.relro = Some((start_page, (end_full_page - start_page) / PAGE_SIZE));
            }
        }

        if let Some((dyn_off, dyn_len)) = dynamic_span {
            if image.interp.is_some() {
                // Dynamically linked images (`PT_INTERP`) defer all dynamic relocations
                // (`R_X86_64_GLOB_DAT`, `JUMP_SLOT`, `64`, `RELATIVE`) to userspace.
            } else if is_pie {
                image.relocations = parse_dynamic_relas(
                    bytes,
                    dyn_off,
                    dyn_len,
                    &image.segments[..image.count],
                    load_bias,
                )?;
            } else {
                return Err(Error::Unsupported);
            }
        }

        if !image.segments().iter().any(|s| {
            s.executable && (s.address..s.address + s.file_size as u64).contains(&image.entry)
        }) {
            return Err(Error::Entry);
        }
        Ok(image)
    }

    pub fn is_pie(&self) -> bool {
        self.is_pie
    }
    pub fn load_bias(&self) -> u64 {
        self.load_bias
    }
    pub fn entry(&self) -> u64 {
        self.entry
    }
    pub fn segments(&self) -> &[Segment] {
        &self.segments[..self.count]
    }
    pub fn data(&self, segment: &Segment) -> &[u8] {
        &self.bytes[segment.offset..segment.offset + segment.file_size]
    }
    pub fn tls(&self) -> Option<TlsSegment> {
        self.tls
    }
    pub fn tls_data(&self) -> &[u8] {
        match self.tls {
            Some(tls) => &self.bytes[tls.offset..tls.offset + tls.file_size],
            None => &[],
        }
    }
    pub fn relocations(&self) -> &[Relocation] {
        &self.relocations
    }
    pub fn interp(&self) -> Option<&'a str> {
        self.interp
    }
    pub fn phdr_vaddr(&self) -> u64 {
        self.phdr_vaddr
    }
    pub fn phnum(&self) -> u16 {
        self.phnum
    }
    pub fn relro(&self) -> Option<(u64, u64)> {
        self.relro
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn put(buf: &mut [u8], at: usize, value: u64, size: usize) {
        buf[at..at + size].copy_from_slice(&value.to_le_bytes()[..size]);
    }

    #[allow(clippy::too_many_arguments)]
    fn write_phdr(
        buf: &mut [u8],
        idx: usize,
        p_type: u64,
        p_flags: u64,
        p_offset: u64,
        p_vaddr: u64,
        p_filesz: u64,
        p_memsz: u64,
        p_align: u64,
    ) {
        let at = 64 + idx * 56;
        put(buf, at, p_type, 4);
        put(buf, at + 4, p_flags, 4);
        put(buf, at + 8, p_offset, 8);
        put(buf, at + 16, p_vaddr, 8);
        put(buf, at + 32, p_filesz, 8);
        put(buf, at + 40, p_memsz, 8);
        put(buf, at + 48, p_align, 8);
    }

    fn build_sparse_pie(memsz: u64) -> Vec<u8> {
        let mut buf = vec![0u8; 8192];
        // ELF64 ET_DYN header
        buf[0..9].copy_from_slice(b"\x7fELF\x02\x01\x01\x00\x00");
        buf[16..18].copy_from_slice(&(ET_DYN as u16).to_le_bytes());
        buf[18..20].copy_from_slice(&62u16.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[24..32].copy_from_slice(&0x1000u64.to_le_bytes()); // e_entry
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

        // One PT_LOAD RX segment at vaddr 0x1000, file_off 0x1000, filesz 0x1000, memsz = `memsz`.
        write_phdr(
            &mut buf, 0, PT_LOAD, 5, 0x1000, 0x1000, 0x1000, memsz, PAGE_SIZE,
        );
        buf[0x1000] = 0xc3; // ret
        buf
    }

    /// Builds a synthetic dynamic or static ELF64 image with optional `PT_INTERP`, `PT_PHDR`,
    /// `PT_DYNAMIC` (containing an `R_X86_64_JUMP_SLOT` relocation), and `PT_GNU_RELRO`.
    fn build_dyn_image(
        e_type: u64,
        base_vaddr: u64,
        interp_bytes: Option<&[u8]>,
        include_pt_phdr: bool,
        relro_vaddr_memsz: Option<(u64, u64)>,
        reloc_type: u32,
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 0x4000];
        buf[0..9].copy_from_slice(b"\x7fELF\x02\x01\x01\x00\x00");
        put(&mut buf, 16, e_type, 2);
        put(&mut buf, 18, 62, 2);
        put(&mut buf, 20, 1, 4);
        put(&mut buf, 24, base_vaddr + 0x1000, 8); // e_entry
        put(&mut buf, 32, 64, 8); // e_phoff
        put(&mut buf, 52, 64, 2); // e_ehsize
        put(&mut buf, 54, 56, 2); // e_phentsize
        put(&mut buf, 56, 7, 2); // e_phnum

        // Phdr 0: PT_PHDR or PT_NULL
        if include_pt_phdr {
            write_phdr(
                &mut buf,
                0,
                PT_PHDR,
                4,
                64,
                base_vaddr + 64,
                7 * 56,
                7 * 56,
                8,
            );
        } else {
            write_phdr(&mut buf, 0, PT_NULL, 0, 0, 0, 0, 0, 0);
        }

        // Phdr 1: PT_INTERP or PT_NULL (stored at file offset 0x300)
        if let Some(interp) = interp_bytes {
            buf[0x300..0x300 + interp.len()].copy_from_slice(interp);
            write_phdr(
                &mut buf,
                1,
                PT_INTERP,
                4,
                0x300,
                base_vaddr + 0x300,
                interp.len() as u64,
                interp.len() as u64,
                1,
            );
        } else {
            write_phdr(&mut buf, 1, PT_NULL, 0, 0, 0, 0, 0, 0);
        }

        // Phdr 2: PT_LOAD RO (covers ELF header + phdrs + PT_INTERP + .rela at +0x400)
        write_phdr(
            &mut buf, 2, PT_LOAD, 4, 0, base_vaddr, 0x500, 0x1000, PAGE_SIZE,
        );
        // Phdr 3: PT_LOAD RX (code at +0x1000)
        write_phdr(
            &mut buf,
            3,
            PT_LOAD,
            5,
            0x1000,
            base_vaddr + 0x1000,
            0x100,
            0x1000,
            PAGE_SIZE,
        );
        // Phdr 4: PT_LOAD RW (2 pages: +0x2000..+0x4000, holds RELRO/GOT/DYNAMIC + .data)
        write_phdr(
            &mut buf,
            4,
            PT_LOAD,
            6,
            0x2000,
            base_vaddr + 0x2000,
            0x1200,
            0x2000,
            PAGE_SIZE,
        );
        // Phdr 5: PT_DYNAMIC at file 0x2100 (vaddr base_vaddr + 0x2100)
        write_phdr(
            &mut buf,
            5,
            PT_DYNAMIC,
            6,
            0x2100,
            base_vaddr + 0x2100,
            64,
            64,
            8,
        );
        // Phdr 6: PT_GNU_RELRO or PT_NULL
        if let Some((rv, rm)) = relro_vaddr_memsz {
            write_phdr(&mut buf, 6, PT_GNU_RELRO, 4, 0x2000, rv, rm, rm, 1);
        } else {
            write_phdr(&mut buf, 6, PT_NULL, 0, 0, 0, 0, 0, 0);
        }

        // Code at entry
        buf[0x1000] = 0xc3;
        // Single Elf64_Rela at file 0x400 (vaddr base_vaddr + 0x400)
        put(&mut buf, 0x400, base_vaddr + 0x2000, 8); // r_offset
        put(&mut buf, 0x408, u64::from(reloc_type), 8); // r_info
        put(&mut buf, 0x410, base_vaddr + 0x1000, 8); // r_addend
        // PT_DYNAMIC at file 0x2100: DT_RELA, DT_RELASZ, DT_RELAENT, DT_NULL
        put(&mut buf, 0x2100, DT_RELA, 8);
        put(&mut buf, 0x2108, base_vaddr + 0x400, 8);
        put(&mut buf, 0x2110, DT_RELASZ, 8);
        put(&mut buf, 0x2118, ELF64_RELA_SIZE, 8);
        put(&mut buf, 0x2120, DT_RELAENT, 8);
        put(&mut buf, 0x2128, ELF64_RELA_SIZE, 8);
        put(&mut buf, 0x2130, DT_NULL, 8);
        put(&mut buf, 0x2138, 0, 8);
        buf
    }

    #[test]
    fn gate_g2_large_pie_budget_accepts_64mib_and_respects_custom_caps() {
        // 64 MiB virtual segment fits cleanly inside Gate G2's 128 MiB / 32,768-page budget
        // without overlapping the heap window (`PIE_LOAD_BASE = 32 MiB`, `WINDOW_BASE = 256 MiB`).
        let bytes = build_sparse_pie(64 * 1024 * 1024);
        let parsed = Image::parse(&bytes).expect("64 MiB sparse ET_DYN PIE must parse");
        assert!(parsed.is_pie());
        assert_eq!(parsed.entry(), PIE_LOAD_BASE + 0x1000);
        assert_eq!(parsed.segments().len(), 1);
        assert_eq!(parsed.interp(), None);
        assert_eq!(parsed.phdr_vaddr(), 0);
        assert_eq!(parsed.phnum(), 1);
        assert_eq!(parsed.relro(), None);

        // Tighter explicit limit rejects the same image with Error::Budget.
        assert_eq!(
            Image::parse_with_limits(&bytes, MAX_BYTES, 1024).unwrap_err(),
            Error::Budget
        );
    }

    #[test]
    fn pt_interp_phdr_and_deferred_dynamic_relocations() {
        const R_X86_64_JUMP_SLOT: u32 = 7;

        // Dynamic ET_DYN with PT_INTERP, PT_PHDR, PT_GNU_RELRO, and R_X86_64_JUMP_SLOT:
        // relocations are deferred to the userspace dynamic linker.
        let dyn_pie = build_dyn_image(
            ET_DYN,
            0,
            Some(b"/lib/ld-rustic.so\0"),
            true,
            Some((0x2000, 0x1000)),
            R_X86_64_JUMP_SLOT,
        );
        let parsed = Image::parse(&dyn_pie).expect("dynamic ET_DYN with PT_INTERP must parse");
        assert!(parsed.is_pie());
        assert_eq!(parsed.interp(), Some("/lib/ld-rustic.so"));
        assert_eq!(parsed.phdr_vaddr(), PIE_LOAD_BASE + 64);
        assert_eq!(parsed.phnum(), 7);
        assert_eq!(parsed.relro(), Some((PIE_LOAD_BASE + 0x2000, 1)));
        assert!(parsed.relocations().is_empty());

        // Fallback phdr_vaddr from PT_LOAD covering e_phoff when PT_PHDR is absent.
        let no_pt_phdr = build_dyn_image(
            ET_DYN,
            0,
            Some(b"/lib/ld-rustic.so\0"),
            false,
            None,
            R_X86_64_JUMP_SLOT,
        );
        let parsed_fallback = Image::parse(&no_pt_phdr).unwrap();
        assert_eq!(parsed_fallback.phdr_vaddr(), PIE_LOAD_BASE + 64);

        // Dynamic ET_EXEC with PT_INTERP and PT_DYNAMIC is accepted.
        let dyn_exec = build_dyn_image(
            ET_EXEC,
            0x40_0000,
            Some(b"/lib/ld-rustic.so\0"),
            true,
            Some((0x40_2000, 0x1000)),
            R_X86_64_JUMP_SLOT,
        );
        let parsed_exec = Image::parse(&dyn_exec).expect("dynamic ET_EXEC with PT_INTERP");
        assert!(!parsed_exec.is_pie());
        assert_eq!(parsed_exec.load_bias(), 0);
        assert_eq!(parsed_exec.interp(), Some("/lib/ld-rustic.so"));
        assert_eq!(parsed_exec.phdr_vaddr(), 0x40_0040);
        assert_eq!(parsed_exec.relro(), Some((0x40_2000, 1)));
        assert!(parsed_exec.relocations().is_empty());

        // Without PT_INTERP, R_X86_64_JUMP_SLOT on static ET_DYN is rejected.
        let static_bad_reloc = build_dyn_image(ET_DYN, 0, None, true, None, R_X86_64_JUMP_SLOT);
        assert_eq!(
            Image::parse(&static_bad_reloc).unwrap_err(),
            Error::Unsupported
        );

        // Without PT_INTERP, PT_DYNAMIC on static ET_EXEC is rejected.
        let static_exec_dyn =
            build_dyn_image(ET_EXEC, 0x40_0000, None, true, None, R_X86_64_RELATIVE);
        assert_eq!(
            Image::parse(&static_exec_dyn).unwrap_err(),
            Error::Unsupported
        );

        // Invalid PT_INTERP paths are rejected: relative path, embedded NUL, empty, duplicate.
        for bad_interp in [
            &b"lib/ld-rustic.so\0"[..],
            &b"/lib\0ld.so\0"[..],
            &b"/lib/ld.so\0\0"[..],
            &b"\0"[..],
        ] {
            let bad = build_dyn_image(ET_DYN, 0, Some(bad_interp), true, None, R_X86_64_JUMP_SLOT);
            assert_eq!(Image::parse(&bad).unwrap_err(), Error::Segment);
        }
        let mut dup = dyn_pie.clone();
        write_phdr(&mut dup, 0, PT_INTERP, 4, 0x300, 0x300, 18, 18, 1);
        assert_eq!(Image::parse(&dup).unwrap_err(), Error::Segment);
    }

    #[test]
    fn pt_gnu_relro_clamps_to_full_pages_and_validates_rw_segment() {
        // Multi-page RELRO ending mid-page (`0x2000..0x3200`) locks only full page `0x2000`,
        // keeping `.data` at `0x3200` writable.
        let mid_page = build_dyn_image(
            ET_DYN,
            0,
            Some(b"/lib/ld-rustic.so\0"),
            true,
            Some((0x2000, 0x1200)),
            R_X86_64_RELATIVE,
        );
        assert_eq!(
            Image::parse(&mid_page).unwrap().relro(),
            Some((PIE_LOAD_BASE + 0x2000, 1))
        );

        // Tiny sub-page RELRO (`0x2000..0x2200`) produces `None` so `.data` is never locked.
        let tiny = build_dyn_image(
            ET_DYN,
            0,
            Some(b"/lib/ld-rustic.so\0"),
            true,
            Some((0x2000, 0x200)),
            R_X86_64_RELATIVE,
        );
        assert_eq!(Image::parse(&tiny).unwrap().relro(), None);

        // LLD-style RELRO starting mid-page and padded to page boundary (`0x2df0..0x3000`).
        let lld_padded = build_dyn_image(
            ET_DYN,
            0,
            Some(b"/lib/ld-rustic.so\0"),
            true,
            Some((0x2df0, 0x210)),
            R_X86_64_RELATIVE,
        );
        assert_eq!(
            Image::parse(&lld_padded).unwrap().relro(),
            Some((PIE_LOAD_BASE + 0x2000, 1))
        );

        // RELRO pointing into an RX segment violates W^X and is rejected.
        let rx_relro = build_dyn_image(
            ET_DYN,
            0,
            Some(b"/lib/ld-rustic.so\0"),
            true,
            Some((0x1000, 0x1000)),
            R_X86_64_RELATIVE,
        );
        assert_eq!(Image::parse(&rx_relro).unwrap_err(), Error::Segment);
    }

    #[test]
    fn parse_interpreter_with_bias_validates_band_and_rejects_nested_interp() {
        // Relocatable `ET_DYN` interpreter in the `INTERP_LOAD_BASE` band.
        let dyn_interp = build_dyn_image(
            ET_DYN,
            0,
            None,
            true,
            Some((0x2000, 0x1000)),
            R_X86_64_RELATIVE,
        );
        let bias = INTERP_LOAD_BASE + 16 * PAGE_SIZE;
        let parsed = Image::parse_interpreter_with_bias(&dyn_interp, MAX_BYTES, MAX_PAGES, bias)
            .expect("ET_DYN interpreter in INTERP band must parse");
        assert!(parsed.is_pie());
        assert_eq!(parsed.load_bias(), bias);
        assert_eq!(parsed.entry(), bias + 0x1000);
        assert_eq!(parsed.relocations().len(), 1);
        assert_eq!(parsed.relro(), Some((bias + 0x2000, 1)));

        // Bias outside `INTERP_LOAD_BASE..INTERP_LOAD_BASE + INTERP_ASLR_SLOTS * PAGE_SIZE` rejected.
        assert_eq!(
            Image::parse_interpreter_with_bias(&dyn_interp, MAX_BYTES, MAX_PAGES, PIE_LOAD_BASE)
                .unwrap_err(),
            Error::Segment
        );
        assert_eq!(
            Image::parse_interpreter_with_bias(
                &dyn_interp,
                MAX_BYTES,
                MAX_PAGES,
                INTERP_LOAD_BASE + INTERP_ASLR_SLOTS * PAGE_SIZE
            )
            .unwrap_err(),
            Error::Segment
        );
        assert_eq!(
            Image::parse_interpreter_with_bias(
                &dyn_interp,
                MAX_BYTES,
                MAX_PAGES,
                INTERP_LOAD_BASE + 1
            )
            .unwrap_err(),
            Error::Segment
        );

        // Fixed-address `ET_EXEC` interpreter (like `/lib/ld-rustic.so` at `0x0A00_0000`).
        let mut exec_interp = build_dyn_image(ET_EXEC, INTERP_LOAD_BASE, None, true, None, 0);
        // Clear PT_DYNAMIC for static ET_EXEC interpreter.
        write_phdr(&mut exec_interp, 5, PT_NULL, 0, 0, 0, 0, 0, 0);
        let parsed_exec = Image::parse_interpreter_with_bias(
            &exec_interp,
            MAX_BYTES,
            MAX_PAGES,
            INTERP_LOAD_BASE,
        )
        .expect("ET_EXEC interpreter must parse");
        assert!(!parsed_exec.is_pie());
        assert_eq!(parsed_exec.load_bias(), 0);
        assert_eq!(parsed_exec.entry(), INTERP_LOAD_BASE + 0x1000);

        // Interpreter that itself declares `PT_INTERP` is unconditionally rejected.
        let nested = build_dyn_image(
            ET_DYN,
            0,
            Some(b"/lib/other.so\0"),
            true,
            None,
            R_X86_64_RELATIVE,
        );
        assert_eq!(
            Image::parse_interpreter_with_bias(&nested, MAX_BYTES, MAX_PAGES, INTERP_LOAD_BASE)
                .unwrap_err(),
            Error::Unsupported
        );
    }
}
