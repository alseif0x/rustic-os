// SPDX-License-Identifier: Apache-2.0
//! Internal ELF64 `ET_DYN` shared-object mapper, symbol resolver (`.gnu.hash` / SysV
//! `.hash` / bounded linear fallback), and W^X page allocator for [`crate::dlfcn`].

use alloc::{string::String, vec::Vec};
use core::ptr;

pub(crate) const PAGE: usize = 4096;
const MAX_PAGES: usize = 1024;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const DT_NULL: u64 = 0;
const DT_PLTRELSZ: u64 = 2;
const DT_HASH: u64 = 4;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_STRSZ: u64 = 10;
const DT_JMPREL: u64 = 23;
const DT_GNU_HASH: u64 = 0x6fff_fef5;

pub(crate) struct DlObject {
    pub name: String,
    pub base: usize,
    pub pages: usize,
    pub load_bias: u64,
    pub global: bool,
    pub refs: usize,
    rw_spans: Vec<(u64, u64)>,
    strtab: u64,
    strsz: u64,
    symtab: u64,
    hash: u64,
    gnu_hash: u64,
}

fn rd16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn rd32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn rd64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}
pub(crate) fn gnu_hash(name: &[u8]) -> u32 {
    name.iter().fold(5381u32, |h, &b| {
        h.wrapping_mul(33).wrapping_add(u32::from(b))
    })
}
fn elf_hash(name: &[u8]) -> u32 {
    let mut h = 0u32;
    for &b in name {
        h = (h << 4).wrapping_add(u32::from(b));
        let g = h & 0xf000_0000;
        if g != 0 {
            h ^= g >> 24;
        }
        h &= !g;
    }
    h
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn alloc_pages(pages: usize) -> Option<usize> {
    rustic_sdk::memory::raw::map(None, pages as u64, true)
        .ok()
        .map(|a| a as usize)
}
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub(crate) fn free_pages(base: usize, pages: usize) {
    let _ = rustic_sdk::memory::raw::unmap(base as u64, pages as u64);
}
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn protect_rx(base: u64, pages: u64) -> bool {
    rustic_sdk::memory::raw::protect_exec(base, pages).is_ok()
}
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn protect_ro(base: u64, pages: u64) -> bool {
    rustic_sdk::memory::raw::protect(base, pages, false).is_ok()
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
fn alloc_pages(pages: usize) -> Option<usize> {
    let layout = alloc::alloc::Layout::from_size_align(pages.checked_mul(PAGE)?, PAGE).ok()?;
    // SAFETY: Non-zero page-multiple size and 4096-byte alignment.
    let p = unsafe { alloc::alloc::alloc_zeroed(layout) };
    (!p.is_null()).then_some(p as usize)
}
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
pub(crate) fn free_pages(base: usize, pages: usize) {
    if let Ok(layout) = alloc::alloc::Layout::from_size_align(pages * PAGE, PAGE) {
        // SAFETY: `base` came from `alloc_zeroed` with this exact `layout`.
        unsafe { alloc::alloc::dealloc(base as *mut u8, layout) };
    }
}
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
fn protect_rx(_base: u64, _pages: u64) -> bool {
    true
}
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
fn protect_ro(_base: u64, _pages: u64) -> bool {
    true
}

impl DlObject {
    fn slice_at(&self, vaddr: u64, len: usize) -> Option<&[u8]> {
        let end = (self.base as u64).checked_add((self.pages * PAGE) as u64)?;
        let v_end = vaddr.checked_add(len as u64)?;
        if vaddr < self.base as u64 || v_end > end {
            return None;
        }
        let p = ptr::with_exposed_provenance::<u8>(vaddr as usize);
        // SAFETY: `[vaddr, v_end)` lies strictly within this object's owned mapped pages.
        Some(unsafe { core::slice::from_raw_parts(p, len) })
    }

    fn write_u64_rw(&self, vaddr: u64, val: u64) -> bool {
        let Some(v_end) = vaddr.checked_add(8) else {
            return false;
        };
        if !self.rw_spans.iter().any(|&(s, e)| vaddr >= s && v_end <= e) {
            return false;
        }
        let p = ptr::with_exposed_provenance_mut::<u8>(vaddr as usize);
        // SAFETY: Verified inside a mapped writable segment before final page protection.
        unsafe { ptr::copy_nonoverlapping(val.to_le_bytes().as_ptr(), p, 8) };
        true
    }

    fn sym_at(&self, idx: u32) -> Option<(u32, u8, u16, u64)> {
        if self.symtab == 0 {
            return None;
        }
        let addr = self
            .load_bias
            .wrapping_add(self.symtab)
            .checked_add(u64::from(idx) * 24)?;
        let raw = self.slice_at(addr, 24)?;
        Some((rd32(raw, 0)?, raw[4], rd16(raw, 6)?, rd64(raw, 8)?))
    }

    fn cstr_at(&self, off: u64) -> Option<&[u8]> {
        if self.strtab == 0 || (self.strsz != 0 && off >= self.strsz) {
            return None;
        }
        let max = if self.strsz != 0 {
            ((self.strsz - off) as usize).min(256)
        } else {
            256
        };
        let s = self.slice_at(
            self.load_bias.wrapping_add(self.strtab).checked_add(off)?,
            max,
        )?;
        Some(&s[..s.iter().position(|&b| b == 0)?])
    }

    fn match_sym(&self, idx: u32, name: &[u8]) -> Option<u64> {
        let (st_name, info, shndx, val) = self.sym_at(idx)?;
        let bind = info >> 4;
        if shndx == 0 || (bind != 1 && bind != 2) {
            return None;
        }
        (self.cstr_at(u64::from(st_name))? == name).then_some(self.load_bias.wrapping_add(val))
    }

    pub(crate) fn lookup(&self, name: &[u8]) -> Option<u64> {
        if name.is_empty() || self.symtab == 0 || self.strtab == 0 {
            return None;
        }
        if self.gnu_hash != 0 {
            let gh = self.load_bias.wrapping_add(self.gnu_hash);
            let hdr = self.slice_at(gh, 16)?;
            let (nb, symoff, bsz, bsh) =
                (rd32(hdr, 0)?, rd32(hdr, 4)?, rd32(hdr, 8)?, rd32(hdr, 12)?);
            if nb == 0 || bsz == 0 {
                return None;
            }
            let h = gnu_hash(name);
            let word = rd64(
                self.slice_at(gh + 16 + (u64::from(h / 64) % u64::from(bsz)) * 8, 8)?,
                0,
            )?;
            let h2 = if bsh < 32 { h >> bsh } else { 0 };
            let mask = (1u64 << (h & 63)) | (1u64 << (h2 & 63));
            if (word & mask) != mask {
                return None;
            }
            let buckets = gh + 16 + u64::from(bsz) * 8;
            let chains = buckets + u64::from(nb) * 4;
            let mut idx = rd32(self.slice_at(buckets + u64::from(h % nb) * 4, 4)?, 0)?;
            if idx < symoff {
                return None;
            }
            for _ in 0..1024 {
                let c = rd32(self.slice_at(chains + u64::from(idx - symoff) * 4, 4)?, 0)?;
                if (c | 1) == (h | 1)
                    && let Some(a) = self.match_sym(idx, name)
                {
                    return Some(a);
                }
                if (c & 1) != 0 {
                    break;
                }
                idx = idx.checked_add(1)?;
            }
            return None;
        }
        if self.hash != 0 {
            let ha = self.load_bias.wrapping_add(self.hash);
            let hdr = self.slice_at(ha, 8)?;
            let (nb, nc) = (rd32(hdr, 0)?, rd32(hdr, 4)?);
            if nb == 0 || nc == 0 {
                return None;
            }
            let mut idx = rd32(
                self.slice_at(ha + 8 + u64::from(elf_hash(name) % nb) * 4, 4)?,
                0,
            )?;
            for _ in 0..nc.min(1024) {
                if idx == 0 || idx >= nc {
                    break;
                }
                if let Some(a) = self.match_sym(idx, name) {
                    return Some(a);
                }
                idx = rd32(self.slice_at(ha + 8 + u64::from(nb + idx) * 4, 4)?, 0)?;
            }
            return None;
        }
        (1..256u32).find_map(|idx| self.match_sym(idx, name))
    }
}

pub(crate) fn load_et_dyn(
    name: &str,
    elf: &[u8],
    global: bool,
    existing: &[Option<DlObject>],
) -> Result<DlObject, &'static [u8]> {
    if elf.len() < 64
        || elf[0..4] != [0x7f, b'E', b'L', b'F']
        || elf[4] != 2
        || elf[5] != 1
        || rd16(elf, 16) != Some(3)
        || rd16(elf, 18) != Some(62)
        || rd16(elf, 54) != Some(56)
    {
        return Err(b"dlopen: invalid ELF64 shared object\0");
    }
    let phoff = rd64(elf, 32).unwrap_or(0) as usize;
    let phnum = usize::from(rd16(elf, 56).unwrap_or(0));
    if phnum == 0 || phnum > 64 {
        return Err(b"dlopen: invalid program headers\0");
    }
    let (mut min_v, mut max_v, mut dyn_seg, mut relro) = (u64::MAX, 0u64, None, None);
    let mut loads = Vec::new();
    for i in 0..phnum {
        let ph = elf
            .get(phoff + i * 56..phoff + (i + 1) * 56)
            .ok_or(b"dlopen: truncated phdr\0".as_slice())?;
        let (pt, pf) = (rd32(ph, 0).unwrap(), rd32(ph, 4).unwrap());
        let (off, va) = (rd64(ph, 8).unwrap(), rd64(ph, 16).unwrap());
        let (fsz, msz) = (rd64(ph, 32).unwrap(), rd64(ph, 40).unwrap());
        if pt == PT_LOAD && msz > 0 {
            if (pf & PF_W) != 0 && (pf & PF_X) != 0 {
                return Err(b"dlopen: W^X segment rejected\0");
            }
            if fsz > msz || off.checked_add(fsz).is_none_or(|e| e > elf.len() as u64) {
                return Err(b"dlopen: segment out of bounds\0");
            }
            min_v = min_v.min(va & !0xfff);
            let end = (va
                .checked_add(msz)
                .ok_or(b"dlopen: overflow\0".as_slice())?
                + 0xfff)
                & !0xfff;
            max_v = max_v.max(end);
            loads.push((pf, off as usize, va, fsz as usize, msz));
        } else if pt == PT_DYNAMIC {
            dyn_seg = Some((va, msz));
        } else if pt == PT_GNU_RELRO && msz > 0 {
            relro = Some((va, msz));
        }
    }
    let pages = ((max_v.saturating_sub(min_v)) / PAGE as u64) as usize;
    if pages == 0 || pages > MAX_PAGES {
        return Err(b"dlopen: invalid image size\0");
    }
    let base = alloc_pages(pages).ok_or(b"dlopen: out of memory\0".as_slice())?;
    let bias = (base as u64).wrapping_sub(min_v);
    let (mut rw_spans, mut rx_spans, mut ro_spans) = (Vec::new(), Vec::new(), Vec::new());
    for &(pf, off, va, fsz, msz) in &loads {
        let dst = bias.wrapping_add(va);
        if fsz > 0 {
            let p = ptr::with_exposed_provenance_mut::<u8>(dst as usize);
            // SAFETY: `[dst, dst+fsz)` lies within freshly allocated zeroed writable pages.
            unsafe { ptr::copy_nonoverlapping(elf[off..off + fsz].as_ptr(), p, fsz) };
        }
        let (sp, ep) = (dst & !0xfff, (dst + msz + 0xfff) & !0xfff);
        if (pf & PF_W) != 0 {
            rw_spans.push((dst, dst + msz));
        } else if (pf & PF_X) != 0 {
            rx_spans.push((sp, (ep - sp) / PAGE as u64));
        } else {
            ro_spans.push((sp, (ep - sp) / PAGE as u64));
        }
    }
    let mut obj = DlObject {
        name: String::from(name),
        base,
        pages,
        load_bias: bias,
        global,
        refs: 1,
        rw_spans,
        strtab: 0,
        strsz: 0,
        symtab: 0,
        hash: 0,
        gnu_hash: 0,
    };
    let (mut rela, mut relasz, mut jmprel, mut pltrelsz) = (0u64, 0u64, 0u64, 0u64);
    if let Some((dva, dsz)) = dyn_seg {
        for i in 0..((dsz as usize) / 16).min(256) {
            let Some(ent) = obj.slice_at(bias.wrapping_add(dva) + (i * 16) as u64, 16) else {
                free_pages(base, pages);
                return Err(b"dlopen: corrupt PT_DYNAMIC\0");
            };
            match rd64(ent, 0).unwrap() {
                DT_NULL => break,
                DT_STRTAB => obj.strtab = rd64(ent, 8).unwrap(),
                DT_STRSZ => obj.strsz = rd64(ent, 8).unwrap(),
                DT_SYMTAB => obj.symtab = rd64(ent, 8).unwrap(),
                DT_HASH => obj.hash = rd64(ent, 8).unwrap(),
                DT_GNU_HASH => obj.gnu_hash = rd64(ent, 8).unwrap(),
                DT_RELA => rela = rd64(ent, 8).unwrap(),
                DT_RELASZ => relasz = rd64(ent, 8).unwrap(),
                DT_JMPREL => jmprel = rd64(ent, 8).unwrap(),
                DT_PLTRELSZ => pltrelsz = rd64(ent, 8).unwrap(),
                _ => {}
            }
        }
    }
    for (tbl, sz) in [(rela, relasz), (jmprel, pltrelsz)] {
        if tbl == 0 || sz == 0 {
            continue;
        }
        let Some(bytes) = obj
            .slice_at(bias.wrapping_add(tbl), sz as usize)
            .map(<[u8]>::to_vec)
        else {
            free_pages(base, pages);
            return Err(b"dlopen: corrupt relocation table\0");
        };
        for chunk in bytes.as_chunks::<24>().0 {
            let (r_off, r_info, r_add) = (
                rd64(chunk, 0).unwrap(),
                rd64(chunk, 8).unwrap(),
                rd64(chunk, 16).unwrap(),
            );
            let (r_type, r_sym) = ((r_info & 0xffff_ffff) as u32, (r_info >> 32) as u32);
            if r_type == 0 {
                continue;
            }
            let val = match r_type {
                8 => bias.wrapping_add(r_add),
                1 | 6 | 7 => {
                    let sym_addr = obj
                        .sym_at(r_sym)
                        .and_then(|(no, _, _, _)| obj.cstr_at(u64::from(no)))
                        .and_then(|nm| {
                            existing
                                .iter()
                                .flatten()
                                .filter(|o| o.global)
                                .find_map(|o| o.lookup(nm))
                                .or_else(|| obj.lookup(nm))
                        });
                    let Some(a) = sym_addr else {
                        free_pages(base, pages);
                        return Err(b"dlopen: unresolved symbol\0");
                    };
                    if r_type == 1 {
                        a.wrapping_add(r_add)
                    } else {
                        a
                    }
                }
                _ => {
                    free_pages(base, pages);
                    return Err(b"dlopen: unsupported relocation\0");
                }
            };
            if !obj.write_u64_rw(bias.wrapping_add(r_off), val) {
                free_pages(base, pages);
                return Err(b"dlopen: relocation target not writable\0");
            }
        }
    }
    for (a, p) in rx_spans {
        if !protect_rx(a, p) {
            free_pages(base, pages);
            return Err(b"dlopen: protect_exec failed\0");
        }
    }
    for (a, p) in ro_spans {
        if !protect_ro(a, p) {
            free_pages(base, pages);
            return Err(b"dlopen: protect RO failed\0");
        }
    }
    if let Some((rva, rmsz)) = relro {
        let sp = bias.wrapping_add(rva) & !0xfff;
        let ep = bias.wrapping_add(rva).wrapping_add(rmsz) & !0xfff;
        if ep > sp && !protect_ro(sp, (ep - sp) / PAGE as u64) {
            free_pages(base, pages);
            return Err(b"dlopen: protect RELRO failed\0");
        }
    }
    Ok(obj)
}

#[cfg(test)]
pub(crate) fn make_test_so() -> Vec<u8> {
    let mut img = alloc::vec![0u8; 0x3000];
    img[0..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    img[16..18].copy_from_slice(&3u16.to_le_bytes());
    img[18..20].copy_from_slice(&62u16.to_le_bytes());
    img[32..40].copy_from_slice(&64u64.to_le_bytes());
    img[54..56].copy_from_slice(&56u16.to_le_bytes());
    img[56..58].copy_from_slice(&4u16.to_le_bytes());
    for (i, &(t, f, va, sz)) in [
        (1u32, 4u32, 0u64, 0x1000u64),
        (1, 5, 0x1000, 0x1000),
        (1, 6, 0x2000, 0x1000),
        (2, 6, 0x2000, 0x100),
    ]
    .iter()
    .enumerate()
    {
        let o = 64 + i * 56;
        img[o..o + 4].copy_from_slice(&t.to_le_bytes());
        img[o + 4..o + 8].copy_from_slice(&f.to_le_bytes());
        img[o + 8..o + 16].copy_from_slice(&va.to_le_bytes());
        img[o + 16..o + 24].copy_from_slice(&va.to_le_bytes());
        img[o + 32..o + 40].copy_from_slice(&sz.to_le_bytes());
        img[o + 40..o + 48].copy_from_slice(&sz.to_le_bytes());
    }
    let dynstr = b"\0plugin_entry\0";
    img[0x300..0x300 + dynstr.len()].copy_from_slice(dynstr);
    img[0x418..0x41c].copy_from_slice(&1u32.to_le_bytes());
    img[0x41c] = (1 << 4) | 2;
    img[0x41e..0x420].copy_from_slice(&1u16.to_le_bytes());
    img[0x420..0x428].copy_from_slice(&0x1020u64.to_le_bytes());
    let h = gnu_hash(b"plugin_entry");
    let bloom = (1u64 << (h & 63)) | (1u64 << ((h >> 6) & 63));
    for (off, v) in [
        (0x500, 1u32),
        (0x504, 1),
        (0x508, 1),
        (0x50c, 6),
        (0x518, 1),
        (0x51c, h | 1),
    ] {
        img[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    img[0x510..0x518].copy_from_slice(&bloom.to_le_bytes());
    img[0x2200..0x2208].copy_from_slice(&0x2300u64.to_le_bytes());
    img[0x2208..0x2210].copy_from_slice(&8u64.to_le_bytes());
    img[0x2210..0x2218].copy_from_slice(&0x1020u64.to_le_bytes());
    for (i, &(k, v)) in [
        (DT_STRTAB, 0x300),
        (DT_STRSZ, dynstr.len() as u64),
        (DT_SYMTAB, 0x400),
        (DT_GNU_HASH, 0x500),
        (DT_RELA, 0x2200),
        (DT_RELASZ, 24),
        (DT_NULL, 0),
    ]
    .iter()
    .enumerate()
    {
        img[0x2000 + i * 16..0x2008 + i * 16].copy_from_slice(&k.to_le_bytes());
        img[0x2008 + i * 16..0x2010 + i * 16].copy_from_slice(&v.to_le_bytes());
    }
    img
}
