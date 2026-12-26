// SPDX-License-Identifier: Apache-2.0
//! Synthetic ELF64 image builders and mock flat memory for `rustic-ld-rustic` host tests.
#![forbid(unsafe_code)]

use alloc::{vec, vec::Vec};

use crate::elf_format::*;

pub(crate) struct FlatMem {
    pub base: u64,
    pub buf: Vec<u8>,
}

impl FlatMem {
    pub(crate) fn new(base: u64, size: usize) -> Self {
        Self {
            base,
            buf: vec![0u8; size],
        }
    }

    pub(crate) fn get_u64(&self, addr: u64) -> u64 {
        let mut b = [0u8; 8];
        assert!(self.read_bytes(addr, &mut b));
        u64::from_le_bytes(b)
    }
}

impl MemoryAccess for FlatMem {
    fn read_bytes(&self, addr: u64, out: &mut [u8]) -> bool {
        let Some(off) = addr.checked_sub(self.base).map(|v| v as usize) else {
            return false;
        };
        let Some(slice) = self.buf.get(off..off + out.len()) else {
            return false;
        };
        out.copy_from_slice(slice);
        true
    }

    fn write_bytes(&mut self, addr: u64, data: &[u8]) -> bool {
        let Some(off) = addr.checked_sub(self.base).map(|v| v as usize) else {
            return false;
        };
        let Some(slice) = self.buf.get_mut(off..off + data.len()) else {
            return false;
        };
        slice.copy_from_slice(data);
        true
    }
}

pub(crate) fn put_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
pub(crate) fn put_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
pub(crate) fn put_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn write_phdr(b: &mut [u8], off: usize, p_type: u32, flags: u32, va: u64, sz: u64) {
    put_u32(b, off, p_type);
    put_u32(b, off + 4, flags);
    put_u64(b, off + 8, va);
    put_u64(b, off + 16, va);
    put_u64(b, off + 24, va);
    put_u64(b, off + 32, sz);
    put_u64(b, off + 40, sz);
    put_u64(b, off + 48, PAGE_SIZE);
}

fn write_sym(b: &mut [u8], off: usize, name: u32, bind: u8, shndx: u16, val: u64) {
    put_u32(b, off, name);
    b[off + 4] = (bind << 4) | 2;
    put_u16(b, off + 6, shndx);
    put_u64(b, off + 8, val);
}

fn write_rela(b: &mut [u8], off: usize, r_off: u64, sym: u32, r_type: u32, addend: u64) {
    put_u64(b, off, r_off);
    put_u64(b, off + 8, (u64::from(sym) << 32) | u64::from(r_type));
    put_u64(b, off + 16, addend);
}

#[derive(Clone, Copy)]
pub(crate) enum HashMode {
    Gnu,
    SysV,
    None,
}

pub(crate) fn build_libmath(mode: HashMode, extra_needed: Option<&str>) -> Vec<u8> {
    let mut img = vec![0u8; 0x3000];
    img[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    img[4..7].copy_from_slice(&[2, 1, 1]);
    put_u16(&mut img, 16, ET_DYN);
    put_u16(&mut img, 18, EM_X86_64);
    put_u32(&mut img, 20, 1);
    put_u64(&mut img, 32, 64);
    put_u16(&mut img, 52, EHDR_SIZE as u16);
    put_u16(&mut img, 54, PHDR_SIZE as u16);
    put_u16(&mut img, 56, 5);
    write_phdr(&mut img, 64, PT_LOAD, PF_R, 0, 0x1000);
    write_phdr(&mut img, 64 + 56, PT_LOAD, PF_R | PF_X, 0x1000, 0x1000);
    write_phdr(&mut img, 64 + 112, PT_LOAD, PF_R | PF_W, 0x2000, 0x1000);
    write_phdr(&mut img, 64 + 168, PT_DYNAMIC, PF_R | PF_W, 0x2000, 0x200);
    write_phdr(&mut img, 64 + 224, PT_GNU_RELRO, PF_R, 0x2000, 0x1000);

    let mut dynstr = b"\0add_nums\0mul_nums\0".to_vec();
    let needed_off = extra_needed.map(|dep| {
        let off = dynstr.len() as u64;
        dynstr.extend_from_slice(dep.as_bytes());
        dynstr.push(0);
        off
    });
    img[0x300..0x300 + dynstr.len()].copy_from_slice(&dynstr);
    write_sym(&mut img, 0x400 + SYM_SIZE, 1, STB_GLOBAL, 1, 0x1000);
    write_sym(&mut img, 0x400 + 2 * SYM_SIZE, 10, STB_GLOBAL, 1, 0x1040);

    let hash_entry = match mode {
        HashMode::Gnu => {
            let h1 = gnu_hash(b"add_nums");
            let h2 = gnu_hash(b"mul_nums");
            put_u32(&mut img, 0x500, 1);
            put_u32(&mut img, 0x504, 1);
            put_u32(&mut img, 0x508, 1);
            put_u32(&mut img, 0x50c, 6);
            let bloom = (1u64 << (h1 & 63))
                | (1u64 << ((h1 >> 6) & 63))
                | (1u64 << (h2 & 63))
                | (1u64 << ((h2 >> 6) & 63));
            put_u64(&mut img, 0x510, bloom);
            put_u32(&mut img, 0x518, 1);
            put_u32(&mut img, 0x51c, h1 & !1);
            put_u32(&mut img, 0x520, h2 | 1);
            Some((DT_GNU_HASH, 0x500u64))
        }
        HashMode::SysV => {
            put_u32(&mut img, 0x500, 1);
            put_u32(&mut img, 0x504, 3);
            put_u32(&mut img, 0x508, 1);
            put_u32(&mut img, 0x510, 2);
            put_u32(&mut img, 0x514, 0);
            Some((DT_HASH, 0x500u64))
        }
        HashMode::None => None,
    };

    write_rela(&mut img, 0x2200, 0x2300, 0, R_X86_64_RELATIVE, 0x1080);
    let mut entries = vec![
        (DT_STRTAB, 0x300),
        (DT_STRSZ, dynstr.len() as u64),
        (DT_SYMTAB, 0x400),
        (DT_SYMENT, SYM_SIZE as u64),
        (DT_RELA, 0x2200),
        (DT_RELASZ, RELA_SIZE as u64),
        (DT_RELAENT, RELA_SIZE as u64),
        (DT_INIT, 0x1080),
        (DT_INIT_ARRAY, 0x2300),
        (DT_INIT_ARRAYSZ, 8),
    ];
    if let Some(h) = hash_entry {
        entries.push(h);
    }
    if let Some(off) = needed_off {
        entries.push((DT_NEEDED, off));
    }
    entries.push((DT_NULL, 0));
    for (i, &(k, v)) in entries.iter().enumerate() {
        put_u64(&mut img, 0x2000 + i * 16, k);
        put_u64(&mut img, 0x2008 + i * 16, v);
    }
    img
}

pub(crate) fn build_main_exe() -> Vec<u8> {
    let mut img = vec![0u8; 0x3000];
    write_phdr(&mut img, 64, PT_PHDR, PF_R, 64, 6 * 56);
    write_phdr(&mut img, 64 + 56, PT_LOAD, PF_R, 0, 0x1000);
    write_phdr(&mut img, 64 + 112, PT_LOAD, PF_R | PF_X, 0x1000, 0x1000);
    write_phdr(&mut img, 64 + 168, PT_LOAD, PF_R | PF_W, 0x2000, 0x1000);
    write_phdr(&mut img, 64 + 224, PT_DYNAMIC, PF_R | PF_W, 0x2000, 0x200);
    write_phdr(&mut img, 64 + 280, PT_GNU_RELRO, PF_R, 0x2000, 0x1000);

    let dynstr = b"\0libmath.so\0add_nums\0mul_nums\0";
    img[0x300..0x300 + dynstr.len()].copy_from_slice(dynstr);
    write_sym(&mut img, 0x400 + SYM_SIZE, 12, STB_GLOBAL, SHN_UNDEF, 0);
    write_sym(&mut img, 0x400 + 2 * SYM_SIZE, 21, STB_GLOBAL, SHN_UNDEF, 0);

    write_rela(&mut img, 0x2200, 0x2400, 0, R_X86_64_RELATIVE, 0x1020);
    write_rela(
        &mut img,
        0x2200 + RELA_SIZE,
        0x2408,
        1,
        R_X86_64_GLOB_DAT,
        0,
    );
    write_rela(&mut img, 0x2200 + 2 * RELA_SIZE, 0x2410, 2, R_X86_64_64, 16);
    write_rela(&mut img, 0x2300, 0x2418, 2, R_X86_64_JUMP_SLOT, 0);

    let entries = [
        (DT_NEEDED, 1),
        (DT_STRTAB, 0x300),
        (DT_STRSZ, dynstr.len() as u64),
        (DT_SYMTAB, 0x400),
        (DT_SYMENT, SYM_SIZE as u64),
        (DT_RELA, 0x2200),
        (DT_RELASZ, (3 * RELA_SIZE) as u64),
        (DT_RELAENT, RELA_SIZE as u64),
        (DT_JMPREL, 0x2300),
        (DT_PLTRELSZ, RELA_SIZE as u64),
        (DT_PLTREL, DT_RELA),
        (DT_NULL, 0),
    ];
    for (i, &(k, v)) in entries.iter().enumerate() {
        put_u64(&mut img, 0x2000 + i * 16, k);
        put_u64(&mut img, 0x2008 + i * 16, v);
    }
    img
}
