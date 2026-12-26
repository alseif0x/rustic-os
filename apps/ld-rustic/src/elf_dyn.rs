// SPDX-License-Identifier: Apache-2.0
//! Pure `#![forbid(unsafe_code)]` ELF64 dynamic linker state machine for `/lib/ld-rustic.so`.
//!
//! Manages loaded objects, `.gnu.hash` / SysV `.hash` / bounded linear `.dynsym`
//! symbol resolution, recursive `DT_NEEDED` dependency loading with cycle detection,
//! `R_X86_64_*` relocations under strict `W^X`, `PT_GNU_RELRO` ranges, and
//! `DT_INIT` / `DT_INIT_ARRAY` constructor collection.
#![forbid(unsafe_code)]

use alloc::{string::String, vec::Vec};

pub use crate::elf_format::*;

const MAX_RELOCATIONS: usize = 65_536;
const MAX_LIB_PAGES: u64 = 4_096;
const MAX_CHAIN_STEPS: usize = 1_024;
const MAX_SYM_NAME: usize = 256;

#[derive(Clone, Debug)]
pub struct LoadedObject {
    pub name: String,
    pub is_main: bool,
    pub load_bias: u64,
    pub mapped_span: Option<PageSpan>,
    pub segments: Vec<MappedSegment>,
    pub rx_spans: Vec<PageSpan>,
    pub ro_spans: Vec<PageSpan>,
    pub relro_span: Option<PageSpan>,
    pub dyn_table: Option<DynTable>,
    pub needed: Vec<String>,
}

impl LoadedObject {
    fn rt_addr(&self, d_ptr: u64) -> Option<u64> {
        (d_ptr != 0).then(|| self.load_bias.wrapping_add(d_ptr))
    }

    /// Returns `true` if `[addr, addr + len)` lies strictly inside a writable non-exec segment.
    pub fn is_writable_range(&self, addr: u64, len: u64) -> bool {
        let Some(end) = addr.checked_add(len) else {
            return false;
        };
        self.segments.iter().any(|s| {
            s.writable
                && !s.executable
                && addr >= s.vaddr
                && s.vaddr.checked_add(s.memsz).is_some_and(|se| end <= se)
        })
    }

    /// Returns `true` if `addr` lies inside an executable non-writable segment.
    pub fn is_exec_addr(&self, addr: u64) -> bool {
        self.segments.iter().any(|s| {
            s.executable
                && !s.writable
                && addr >= s.vaddr
                && s.vaddr.checked_add(s.memsz).is_some_and(|se| addr < se)
        })
    }

    fn segment_end_for(&self, addr: u64) -> Option<u64> {
        self.segments.iter().find_map(|s| {
            let end = s.vaddr.checked_add(s.memsz)?;
            (addr >= s.vaddr && addr < end).then_some(end)
        })
    }

    fn read_sym(&self, mem: &impl MemoryAccess, idx: u32) -> Option<ElfSym> {
        let dt = self.dyn_table.as_ref()?;
        let addr = self
            .rt_addr(dt.symtab)?
            .checked_add(u64::from(idx).checked_mul(SYM_SIZE as u64)?)?;
        let mut raw = [0u8; SYM_SIZE];
        if !mem.read_bytes(addr, &mut raw) {
            return None;
        }
        Some(ElfSym {
            st_name: rd_u32(&raw, 0)?,
            st_info: raw[4],
            st_shndx: rd_u16(&raw, 6)?,
            st_value: rd_u64(&raw, 8)?,
        })
    }

    fn read_cstr(&self, mem: &impl MemoryAccess, str_off: u64) -> Option<Vec<u8>> {
        let dt = self.dyn_table.as_ref()?;
        let strtab = self.rt_addr(dt.strtab)?;
        if dt.strsz != 0 && str_off >= dt.strsz {
            return None;
        }
        let max_len = if dt.strsz != 0 {
            ((dt.strsz - str_off) as usize).min(MAX_SYM_NAME)
        } else {
            MAX_SYM_NAME
        };
        let base = strtab.checked_add(str_off)?;
        let mut out = Vec::new();
        for i in 0..max_len {
            let mut b = [0u8; 1];
            if !mem.read_bytes(base.checked_add(i as u64)?, &mut b) {
                return None;
            }
            if b[0] == 0 {
                return Some(out);
            }
            out.push(b[0]);
        }
        None
    }

    fn sym_matches(&self, mem: &impl MemoryAccess, idx: u32, name: &[u8]) -> Option<(u64, u8)> {
        let sym = self.read_sym(mem, idx)?;
        if !sym.is_exported_defined() {
            return None;
        }
        let sym_name = self.read_cstr(mem, u64::from(sym.st_name))?;
        (sym_name.as_slice() == name)
            .then_some((self.load_bias.wrapping_add(sym.st_value), sym.bind()))
    }

    /// Looks up an exported defined symbol using `.gnu.hash`, SysV `.hash`, or linear `.dynsym`.
    pub fn lookup_symbol(&self, mem: &impl MemoryAccess, name: &[u8]) -> Option<(u64, u8)> {
        let dt = self.dyn_table.as_ref()?;
        if dt.symtab == 0 || dt.strtab == 0 || name.is_empty() {
            return None;
        }
        if let Some(gh) = self.rt_addr(dt.gnu_hash) {
            return self.lookup_gnu_hash(mem, gh, name);
        }
        if let Some(sh) = self.rt_addr(dt.hash) {
            return self.lookup_sysv_hash(mem, sh, name);
        }
        self.lookup_linear(mem, name)
    }

    fn lookup_gnu_hash(
        &self,
        mem: &impl MemoryAccess,
        gh_addr: u64,
        name: &[u8],
    ) -> Option<(u64, u8)> {
        let nbuckets = mem_u32(mem, gh_addr)?;
        let symoffset = mem_u32(mem, gh_addr.checked_add(4)?)?;
        let bloom_size = mem_u32(mem, gh_addr.checked_add(8)?)?;
        let bloom_shift = mem_u32(mem, gh_addr.checked_add(12)?)?;
        if nbuckets == 0 || bloom_size == 0 || nbuckets > 65_536 || bloom_size > 65_536 {
            return None;
        }
        let h = gnu_hash(name);
        let bloom_addr = gh_addr.checked_add(16)?;
        let word_idx = u64::from(h / 64) % u64::from(bloom_size);
        let word = mem_u64(mem, bloom_addr.checked_add(word_idx.checked_mul(8)?)?)?;
        let h2 = if bloom_shift < 32 {
            h >> bloom_shift
        } else {
            0
        };
        let mask = (1u64 << (h & 63)) | (1u64 << (h2 & 63));
        if (word & mask) != mask {
            return None;
        }
        let buckets = bloom_addr.checked_add(u64::from(bloom_size).checked_mul(8)?)?;
        let chains = buckets.checked_add(u64::from(nbuckets).checked_mul(4)?)?;
        let mut idx = mem_u32(
            mem,
            buckets.checked_add(u64::from(h % nbuckets).checked_mul(4)?)?,
        )?;
        if idx < symoffset {
            return None;
        }
        for _ in 0..MAX_CHAIN_STEPS {
            let c_off = u64::from(idx.checked_sub(symoffset)?).checked_mul(4)?;
            let chain_val = mem_u32(mem, chains.checked_add(c_off)?)?;
            if (chain_val | 1) == (h | 1)
                && let Some(found) = self.sym_matches(mem, idx, name)
            {
                return Some(found);
            }
            if (chain_val & 1) != 0 {
                break;
            }
            idx = idx.checked_add(1)?;
        }
        None
    }

    fn lookup_sysv_hash(
        &self,
        mem: &impl MemoryAccess,
        hash_addr: u64,
        name: &[u8],
    ) -> Option<(u64, u8)> {
        let nbucket = mem_u32(mem, hash_addr)?;
        let nchain = mem_u32(mem, hash_addr.checked_add(4)?)?;
        if nbucket == 0 || nchain == 0 || nbucket > 65_536 || nchain > 65_536 {
            return None;
        }
        let buckets = hash_addr.checked_add(8)?;
        let chains = buckets.checked_add(u64::from(nbucket).checked_mul(4)?)?;
        let mut idx = mem_u32(
            mem,
            buckets.checked_add(u64::from(elf_hash(name) % nbucket).checked_mul(4)?)?,
        )?;
        for _ in 0..(nchain as usize).min(MAX_CHAIN_STEPS) {
            if idx == 0 || idx >= nchain {
                break;
            }
            if let Some(found) = self.sym_matches(mem, idx, name) {
                return Some(found);
            }
            idx = mem_u32(mem, chains.checked_add(u64::from(idx).checked_mul(4)?)?)?;
        }
        None
    }

    fn lookup_linear(&self, mem: &impl MemoryAccess, name: &[u8]) -> Option<(u64, u8)> {
        let dt = self.dyn_table.as_ref()?;
        let symtab = self.rt_addr(dt.symtab)?;
        let mut bound_end = self.segment_end_for(symtab)?;
        if let Some(strtab) = self.rt_addr(dt.strtab)
            && strtab > symtab
            && strtab < bound_end
        {
            bound_end = strtab;
        }
        let max_syms = (((bound_end - symtab) as usize) / SYM_SIZE).min(MAX_CHAIN_STEPS);
        for idx in 1..max_syms {
            if let Some(found) = self.sym_matches(mem, idx as u32, name) {
                return Some(found);
            }
        }
        None
    }
}

#[derive(Default)]
pub struct LinkerState {
    objects: Vec<LoadedObject>,
}

impl LinkerState {
    pub const fn new() -> Self {
        Self {
            objects: Vec::new(),
        }
    }

    pub fn objects(&self) -> &[LoadedObject] {
        &self.objects
    }

    pub fn has_pending_needed(&self) -> bool {
        self.objects.iter().any(|obj| {
            obj.needed
                .iter()
                .any(|dep| !self.objects.iter().any(|loaded| loaded.name == *dep))
        })
    }

    /// Registers the kernel-mapped main executable from its SysV `AT_PHDR`/`AT_PHNUM`.
    pub fn register_main(
        &mut self,
        mem: &impl MemoryAccess,
        auxv: &AuxvInfo,
    ) -> Result<(), LinkError> {
        let phnum = usize::try_from(auxv.phnum).map_err(|_| LinkError::InvalidAuxv)?;
        if phnum == 0 || phnum > MAX_PHDRS || auxv.phent != PHDR_SIZE as u64 {
            return Err(LinkError::InvalidAuxv);
        }
        let mut phdrs = Vec::with_capacity(phnum);
        for i in 0..phnum {
            let mut raw = [0u8; PHDR_SIZE];
            let addr = auxv
                .phdr
                .checked_add((i * PHDR_SIZE) as u64)
                .ok_or(LinkError::InvalidPhdr)?;
            if !mem.read_bytes(addr, &mut raw) {
                return Err(LinkError::MemoryFault);
            }
            phdrs.push(parse_phdr(&raw).ok_or(LinkError::InvalidPhdr)?);
        }
        let load_bias = if let Some(pt_phdr) = phdrs.iter().find(|p| p.p_type == PT_PHDR) {
            auxv.phdr.wrapping_sub(pt_phdr.p_vaddr)
        } else if let Some(first) = phdrs
            .iter()
            .find(|p| p.p_type == PT_LOAD && p.p_offset == 0)
        {
            (auxv.phdr & !(PAGE_SIZE - 1)).wrapping_sub(first.p_vaddr & !(PAGE_SIZE - 1))
        } else {
            return Err(LinkError::InvalidPhdr);
        };
        self.objects.push(build_object(
            String::from("main"),
            true,
            load_bias,
            None,
            &phdrs,
            mem,
        )?);
        Ok(())
    }

    /// Loads an `ET_DYN` shared object `.so` into pages allocated by `alloc_span`.
    pub fn load_shared_object<A>(
        &mut self,
        mem: &mut impl MemoryAccess,
        name: &str,
        elf: &[u8],
        alloc_span: &mut A,
    ) -> Result<usize, LinkError>
    where
        A: FnMut(u64) -> Result<u64, LinkError>,
    {
        if self.objects.len() >= MAX_OBJECTS {
            return Err(LinkError::TooManyObjects);
        }
        if !validate_soname(name) {
            return Err(LinkError::InvalidSoname);
        }
        let (phdrs, min_v, total_pages) = parse_et_dyn_image(elf, MAX_LIB_PAGES)?;
        let mapped_base = alloc_span(total_pages)?;
        if mapped_base == 0 || !mapped_base.is_multiple_of(PAGE_SIZE) {
            return Err(LinkError::AllocationFailed);
        }
        let load_bias = mapped_base.wrapping_sub(min_v);
        copy_load_segments(elf, &phdrs, load_bias, mem)?;
        let span = Some(PageSpan {
            base: mapped_base,
            pages: total_pages,
        });
        let obj = build_object(String::from(name), false, load_bias, span, &phdrs, mem)?;
        let idx = self.objects.len();
        self.objects.push(obj);
        Ok(idx)
    }

    /// Recursively loads all `DT_NEEDED` libraries using BFS with cycle detection.
    pub fn resolve_dependencies<F, A>(
        &mut self,
        mem: &mut impl MemoryAccess,
        load_file: &mut F,
        alloc_span: &mut A,
    ) -> Result<(), LinkError>
    where
        F: FnMut(&str) -> Result<Vec<u8>, LinkError>,
        A: FnMut(u64) -> Result<u64, LinkError>,
    {
        let mut cursor = 0usize;
        while cursor < self.objects.len() {
            let deps = self.objects[cursor].needed.clone();
            for dep in deps {
                if !validate_soname(&dep) {
                    return Err(LinkError::InvalidSoname);
                }
                if self.objects.iter().any(|o| o.name == dep) {
                    continue;
                }
                let bytes = load_file(&dep)?;
                self.load_shared_object(mem, &dep, &bytes, alloc_span)?;
            }
            cursor += 1;
        }
        Ok(())
    }

    /// Resolves `name` across the global symbol scope (main first, then loaded `.so`s).
    pub fn lookup_global(&self, mem: &impl MemoryAccess, name: &[u8]) -> Option<u64> {
        let mut weak_match = None;
        for obj in &self.objects {
            if let Some((addr, bind)) = obj.lookup_symbol(mem, name) {
                if bind == STB_GLOBAL {
                    return Some(addr);
                }
                weak_match.get_or_insert(addr);
            }
        }
        weak_match
    }

    /// Applies `DT_RELA` and `DT_JMPREL` relocations for all loaded objects.
    pub fn apply_all_relocations(&self, mem: &mut impl MemoryAccess) -> Result<usize, LinkError> {
        let mut total = 0usize;
        for obj in &self.objects {
            let Some(dt) = obj.dyn_table.as_ref() else {
                continue;
            };
            if dt.rela != 0 && dt.relasz != 0 {
                total += self.apply_rela_table(mem, obj, dt.rela, dt.relasz)?;
            }
            if dt.jmprel != 0 && dt.pltrelsz != 0 {
                total += self.apply_rela_table(mem, obj, dt.jmprel, dt.pltrelsz)?;
            }
        }
        Ok(total)
    }

    fn apply_rela_table(
        &self,
        mem: &mut impl MemoryAccess,
        obj: &LoadedObject,
        table_vaddr: u64,
        table_sz: u64,
    ) -> Result<usize, LinkError> {
        if !table_sz.is_multiple_of(RELA_SIZE as u64) {
            return Err(LinkError::InvalidDynamic);
        }
        let count =
            usize::try_from(table_sz / RELA_SIZE as u64).map_err(|_| LinkError::BudgetExceeded)?;
        if count > MAX_RELOCATIONS {
            return Err(LinkError::BudgetExceeded);
        }
        let base = obj.load_bias.wrapping_add(table_vaddr);
        for i in 0..count {
            let mut raw = [0u8; RELA_SIZE];
            let entry = base
                .checked_add((i * RELA_SIZE) as u64)
                .ok_or(LinkError::InvalidDynamic)?;
            if !mem.read_bytes(entry, &mut raw) {
                return Err(LinkError::MemoryFault);
            }
            let r_offset = rd_u64(&raw, 0).ok_or(LinkError::InvalidDynamic)?;
            let r_info = rd_u64(&raw, 8).ok_or(LinkError::InvalidDynamic)?;
            let r_addend = rd_u64(&raw, 16).ok_or(LinkError::InvalidDynamic)?;
            let (r_type, r_sym) = ((r_info & 0xffff_ffff) as u32, (r_info >> 32) as u32);
            if r_type == R_X86_64_NONE {
                continue;
            }
            let target = obj.load_bias.wrapping_add(r_offset);
            if !obj.is_writable_range(target, 8) {
                return Err(LinkError::InvalidRelocationTarget);
            }
            let value = match r_type {
                R_X86_64_RELATIVE => obj.load_bias.wrapping_add(r_addend),
                R_X86_64_64 => self
                    .resolve_sym_for(mem, obj, r_sym)?
                    .wrapping_add(r_addend),
                R_X86_64_GLOB_DAT | R_X86_64_JUMP_SLOT => self.resolve_sym_for(mem, obj, r_sym)?,
                other => return Err(LinkError::UnsupportedRelocation(other)),
            };
            if !mem.write_u64(target, value) {
                return Err(LinkError::MemoryFault);
            }
        }
        Ok(count)
    }

    fn resolve_sym_for(
        &self,
        mem: &impl MemoryAccess,
        obj: &LoadedObject,
        sym_idx: u32,
    ) -> Result<u64, LinkError> {
        if sym_idx == 0 {
            return Ok(0);
        }
        let sym = obj
            .read_sym(mem, sym_idx)
            .ok_or(LinkError::UnresolvedSymbol)?;
        let name = obj
            .read_cstr(mem, u64::from(sym.st_name))
            .ok_or(LinkError::UnresolvedSymbol)?;
        if let Some(addr) = self.lookup_global(mem, &name) {
            return Ok(addr);
        }
        if sym.bind() == STB_WEAK {
            Ok(0)
        } else {
            Err(LinkError::UnresolvedSymbol)
        }
    }

    /// Collects validated `DT_INIT` and `DT_INIT_ARRAY` constructor addresses in reverse load order.
    pub fn collect_init_fns(&self, mem: &impl MemoryAccess) -> Result<Vec<u64>, LinkError> {
        let mut fns = Vec::new();
        for obj in self.objects.iter().rev() {
            let Some(dt) = obj.dyn_table.as_ref() else {
                continue;
            };
            if let Some(init_addr) = obj.rt_addr(dt.init) {
                if !obj.is_exec_addr(init_addr) {
                    return Err(LinkError::InvalidDynamic);
                }
                fns.push(init_addr);
            }
            if dt.init_array != 0 && dt.init_arraysz != 0 {
                if !dt.init_arraysz.is_multiple_of(8) {
                    return Err(LinkError::InvalidDynamic);
                }
                let arr_base = obj.load_bias.wrapping_add(dt.init_array);
                for i in 0..((dt.init_arraysz / 8) as usize).min(128) {
                    let slot = arr_base
                        .checked_add((i * 8) as u64)
                        .ok_or(LinkError::InvalidDynamic)?;
                    let func = mem_u64(mem, slot).ok_or(LinkError::MemoryFault)?;
                    if func == 0 || func == u64::MAX {
                        continue;
                    }
                    if !obj.is_exec_addr(func) {
                        return Err(LinkError::InvalidDynamic);
                    }
                    fns.push(func);
                }
            }
        }
        Ok(fns)
    }

    /// Collects all `PT_GNU_RELRO` page spans across loaded objects.
    pub fn collect_relro_spans(&self) -> Vec<PageSpan> {
        self.objects.iter().filter_map(|o| o.relro_span).collect()
    }
}

fn build_object(
    name: String,
    is_main: bool,
    load_bias: u64,
    mapped_span: Option<PageSpan>,
    phdrs: &[Phdr],
    mem: &impl MemoryAccess,
) -> Result<LoadedObject, LinkError> {
    let layout = layout_from_phdrs(load_bias, phdrs, mem)?;
    let mut obj = LoadedObject {
        name,
        is_main,
        load_bias,
        mapped_span,
        segments: layout.segments,
        rx_spans: layout.rx_spans,
        ro_spans: layout.ro_spans,
        relro_span: layout.relro_span,
        dyn_table: layout.dyn_table,
        needed: Vec::new(),
    };
    if let Some(offsets) = obj.dyn_table.as_ref().map(|d| d.needed_offsets.clone()) {
        for off in offsets {
            let raw = obj.read_cstr(mem, off).ok_or(LinkError::InvalidDynamic)?;
            obj.needed
                .push(String::from_utf8(raw).map_err(|_| LinkError::InvalidSoname)?);
        }
    }
    Ok(obj)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf_test_img::{FlatMem, HashMode, build_libmath, build_main_exe, put_u32};
    use alloc::vec;

    #[test]
    fn full_dynamic_link_resolves_gnu_sysv_and_linear_relocs_init_and_relro() {
        for mode in [HashMode::Gnu, HashMode::SysV, HashMode::None] {
            let app_base = 0x200_0000u64;
            let mut mem = FlatMem::new(app_base, 0x4_0000);
            assert!(mem.write_bytes(app_base, &build_main_exe()));
            let stack = [
                0,
                0,
                0,
                AT_PHDR,
                app_base + 64,
                AT_PHENT,
                PHDR_SIZE as u64,
                AT_PHNUM,
                6,
                AT_PAGESZ,
                PAGE_SIZE,
                AT_BASE,
                0x0A00_0000,
                AT_ENTRY,
                app_base + 0x1000,
                AT_NULL,
                0,
                0,
            ];
            let auxv = parse_sysv_stack_auxv(&stack).expect("valid sysv auxv");
            assert_eq!((auxv.entry, auxv.base), (app_base + 0x1000, 0x0A00_0000));

            let mut linker = LinkerState::new();
            linker.register_main(&mem, &auxv).expect("register main");
            assert!(linker.has_pending_needed());

            // Also verify cycle detection: libmath.so depends on itself via DT_NEEDED.
            let lib_bytes = build_libmath(mode, Some("libmath.so"));
            let mut cursor = app_base + 0x1_0000;
            linker
                .resolve_dependencies(
                    &mut mem,
                    &mut |name| {
                        assert_eq!(name, "libmath.so");
                        Ok(lib_bytes.clone())
                    },
                    &mut |pages| {
                        let base = cursor;
                        cursor += pages * PAGE_SIZE + PAGE_SIZE;
                        Ok(base)
                    },
                )
                .expect("resolve deps with cycle detection");
            assert_eq!(linker.objects().len(), 2);
            let lib_base = linker.objects()[1].load_bias;

            assert_eq!(linker.apply_all_relocations(&mut mem).unwrap(), 5);
            assert_eq!(mem.get_u64(app_base + 0x2400), app_base + 0x1020);
            assert_eq!(mem.get_u64(app_base + 0x2408), lib_base + 0x1000);
            assert_eq!(mem.get_u64(app_base + 0x2410), lib_base + 0x1040 + 16);
            assert_eq!(mem.get_u64(app_base + 0x2418), lib_base + 0x1040);
            assert_eq!(
                linker.collect_init_fns(&mem).unwrap(),
                vec![lib_base + 0x1080, lib_base + 0x1080]
            );
            assert_eq!(
                linker.collect_relro_spans(),
                vec![
                    PageSpan {
                        base: app_base + 0x2000,
                        pages: 1
                    },
                    PageSpan {
                        base: lib_base + 0x2000,
                        pages: 1
                    },
                ]
            );
        }
    }

    #[test]
    fn rejects_invalid_auxv_and_wx_shared_object() {
        assert!(parse_auxv(&[AT_NULL, 0]).is_none());
        let mut bad_so = build_libmath(HashMode::Gnu, None);
        put_u32(&mut bad_so, 64 + 56 + 4, PF_R | PF_W | PF_X);
        let mut mem = FlatMem::new(0x100_0000, 0x2_0000);
        let mut linker = LinkerState::new();
        assert_eq!(
            linker.load_shared_object(&mut mem, "libbad.so", &bad_so, &mut |_| Ok(0x101_0000)),
            Err(LinkError::WxViolation)
        );
    }
}
