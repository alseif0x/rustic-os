// SPDX-License-Identifier: Apache-2.0
//! Bounded ELF64 loader supporting static `ET_EXEC`, position-independent `ET_DYN`
//! (`PT_DYNAMIC` / `R_X86_64_RELATIVE`), and `PT_TLS` thread-local templates.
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
/// Maximum downward 4 KiB page jitter applied to the main user stack for ASLR (`64` pages = 256 KiB).
pub const STACK_ASLR_MAX_PAGES: u64 = 64;
/// Maximum `PT_TLS` per-thread memory template size (16 KiB, fits cleanly at
/// the top of a 64 KiB thread stack alongside its 16-byte Variant-II TCB).
pub const MAX_TLS_BYTES: usize = 16 * 1024;
/// Maximum `R_X86_64_RELATIVE` relocation entries admitted per PIE executable.
pub const MAX_RELOCATIONS: usize = 65_536;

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
                if !pie_bias.is_multiple_of(PAGE_SIZE)
                    || !(PIE_LOAD_BASE..PIE_LOAD_BASE + PIE_ASLR_SLOTS * PAGE_SIZE)
                        .contains(&pie_bias)
                {
                    return Err(Error::Segment);
                }
                (true, pie_bias)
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
        };
        let mut pages = STACK_PAGES;
        let mut previous_end = PAGE_SIZE;
        let mut dynamic_span: Option<(usize, usize)> = None;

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
                PT_NULL | PT_NOTE | PT_PHDR | PT_GNU_EH_FRAME | PT_GNU_RELRO => continue,
                PT_GNU_STACK => {
                    // Reject executable stacks (PF_X = 1) unconditionally.
                    if flags & 1 != 0 {
                        return Err(Error::Segment);
                    }
                    continue;
                }
                PT_DYNAMIC => {
                    if !is_pie || dynamic_span.is_some() {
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
                // PT_INTERP and any other unknown header types remain rejected.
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
                        || address % alignment != file_offset % alignment))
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

        if let Some((dyn_off, dyn_len)) = dynamic_span {
            image.relocations = parse_dynamic_relas(
                bytes,
                dyn_off,
                dyn_len,
                &image.segments[..image.count],
                load_bias,
            )?;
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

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
        let ph = 64;
        buf[ph..ph + 4].copy_from_slice(&(PT_LOAD as u32).to_le_bytes());
        buf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
        buf[ph + 8..ph + 16].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[ph + 16..ph + 24].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[ph + 32..ph + 40].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[ph + 40..ph + 48].copy_from_slice(&memsz.to_le_bytes());
        buf[ph + 48..ph + 56].copy_from_slice(&PAGE_SIZE.to_le_bytes());
        buf[0x1000] = 0xc3; // ret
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

        // Tighter explicit limit rejects the same image with Error::Budget.
        assert_eq!(
            Image::parse_with_limits(&bytes, MAX_BYTES, 1024).unwrap_err(),
            Error::Budget
        );
    }
}
