// SPDX-License-Identifier: Apache-2.0
//! Scatter-gather guest physical RAM abstraction and full x86/x86-64 page-table walker (`M95`).
//!
//! Enables Ring-3 VMM device emulation and MMIO instruction fetching across up to
//! `128 MiB` of discontiguous 4 MiB VMO chunks with `#![forbid(unsafe_code)]`.

use rustic_sdk::vm::VmVcpuState;

/// `CR0.PG` (bit 31): Paging Enable.
pub const CR0_PG: u64 = 1 << 31;
/// `CR4.PSE` (bit 4): Page Size Extension (32-bit 4 MiB pages).
pub const CR4_PSE: u64 = 1 << 4;
/// `CR4.PAE` (bit 5): Physical Address Extension.
pub const CR4_PAE: u64 = 1 << 5;
/// `IA32_EFER.LMA` (bit 10): Long Mode Active.
pub const EFER_LMA: u64 = 1 << 10;

const PTE_PRESENT: u64 = 1 << 0;
const PTE_PS: u64 = 1 << 7;
const ADDR_MASK_52: u64 = 0x000F_FFFF_FFFF_F000;
const PAGE_1G_MASK: u64 = 0x000F_FFFF_C000_0000;
const PAGE_2M_MASK: u64 = 0x000F_FFFF_FFE0_0000;
const MAX_X86_INSN_LEN: usize = 15;

/// Bounds-checked scatter-gather view over guest physical RAM.
pub trait GuestMem {
    /// Total contiguous guest physical RAM length in bytes.
    fn total_len(&self) -> usize;

    /// Copies `dst.len()` bytes starting at guest physical address `gpa` into `dst`.
    /// Returns `false` (leaving `dst` untouched) if the range exceeds guest RAM.
    fn read_bytes(&self, gpa: u64, dst: &mut [u8]) -> bool;

    /// Copies `src` into guest physical memory starting at `gpa`.
    /// Returns `false` (without partial writes) if the range exceeds guest RAM.
    fn write_bytes(&mut self, gpa: u64, src: &[u8]) -> bool;

    /// Zero-fills `len` bytes starting at `gpa`. Returns `false` if out of bounds.
    fn fill_zero(&mut self, gpa: u64, len: usize) -> bool {
        let Some(start) = usize::try_from(gpa).ok() else {
            return false;
        };
        let Some(end) = start.checked_add(len) else {
            return false;
        };
        if end > self.total_len() {
            return false;
        }
        let zeros = [0u8; 256];
        let mut cur = gpa;
        let mut rem = len;
        while rem > 0 {
            let chunk = rem.min(zeros.len());
            if !self.write_bytes(cur, &zeros[..chunk]) {
                return false;
            }
            cur = cur.wrapping_add(chunk as u64);
            rem -= chunk;
        }
        true
    }

    fn read_u8(&self, gpa: u64) -> Option<u8> {
        let mut b = [0u8; 1];
        self.read_bytes(gpa, &mut b).then_some(b[0])
    }

    fn read_u16(&self, gpa: u64) -> Option<u16> {
        let mut b = [0u8; 2];
        self.read_bytes(gpa, &mut b).then(|| u16::from_le_bytes(b))
    }

    fn read_u32(&self, gpa: u64) -> Option<u32> {
        let mut b = [0u8; 4];
        self.read_bytes(gpa, &mut b).then(|| u32::from_le_bytes(b))
    }

    fn read_u64(&self, gpa: u64) -> Option<u64> {
        let mut b = [0u8; 8];
        self.read_bytes(gpa, &mut b).then(|| u64::from_le_bytes(b))
    }

    fn write_u8(&mut self, gpa: u64, val: u8) -> bool {
        self.write_bytes(gpa, &[val])
    }

    fn write_u16(&mut self, gpa: u64, val: u16) -> bool {
        self.write_bytes(gpa, &val.to_le_bytes())
    }

    fn write_u32(&mut self, gpa: u64, val: u32) -> bool {
        self.write_bytes(gpa, &val.to_le_bytes())
    }

    fn write_u64(&mut self, gpa: u64, val: u64) -> bool {
        self.write_bytes(gpa, &val.to_le_bytes())
    }
}

/// Single contiguous byte-slice [`GuestMem`] implementation.
pub struct SliceGuestMem<'a>(pub &'a mut [u8]);

impl<'a> SliceGuestMem<'a> {
    pub fn new(slice: &'a mut [u8]) -> Self {
        Self(slice)
    }
}

impl GuestMem for SliceGuestMem<'_> {
    fn total_len(&self) -> usize {
        self.0.len()
    }

    fn read_bytes(&self, gpa: u64, dst: &mut [u8]) -> bool {
        let Some(start) = usize::try_from(gpa).ok() else {
            return false;
        };
        let Some(end) = start.checked_add(dst.len()) else {
            return false;
        };
        let Some(src) = self.0.get(start..end) else {
            return false;
        };
        dst.copy_from_slice(src);
        true
    }

    fn write_bytes(&mut self, gpa: u64, src: &[u8]) -> bool {
        let Some(start) = usize::try_from(gpa).ok() else {
            return false;
        };
        let Some(end) = start.checked_add(src.len()) else {
            return false;
        };
        let Some(dst) = self.0.get_mut(start..end) else {
            return false;
        };
        dst.copy_from_slice(src);
        true
    }

    fn fill_zero(&mut self, gpa: u64, len: usize) -> bool {
        let Some(start) = usize::try_from(gpa).ok() else {
            return false;
        };
        let Some(end) = start.checked_add(len) else {
            return false;
        };
        let Some(dst) = self.0.get_mut(start..end) else {
            return false;
        };
        dst.fill(0);
        true
    }
}

/// Multi-chunk scatter-gather [`GuestMem`] spanning multiple discontiguous VMO slices
/// (e.g. up to 32 x 4 MiB = `128 MiB` guest RAM).
pub struct ChunkedGuestMem<'a, 'b>(pub &'a mut [&'b mut [u8]]);

impl<'a, 'b> ChunkedGuestMem<'a, 'b> {
    pub fn new(chunks: &'a mut [&'b mut [u8]]) -> Self {
        Self(chunks)
    }

    fn checked_bounds(&self, gpa: u64, len: usize) -> Option<usize> {
        let start = usize::try_from(gpa).ok()?;
        let end = start.checked_add(len)?;
        (end <= self.total_len()).then_some(start)
    }
}

impl GuestMem for ChunkedGuestMem<'_, '_> {
    fn total_len(&self) -> usize {
        self.0
            .iter()
            .fold(0usize, |acc, chunk| acc.saturating_add(chunk.len()))
    }

    fn read_bytes(&self, gpa: u64, dst: &mut [u8]) -> bool {
        let Some(mut rem_off) = self.checked_bounds(gpa, dst.len()) else {
            return false;
        };
        let mut dst_pos = 0usize;
        for chunk in self.0.iter() {
            if dst_pos >= dst.len() {
                break;
            }
            if rem_off >= chunk.len() {
                rem_off -= chunk.len();
                continue;
            }
            let take = (dst.len() - dst_pos).min(chunk.len() - rem_off);
            dst[dst_pos..dst_pos + take].copy_from_slice(&chunk[rem_off..rem_off + take]);
            rem_off = 0;
            dst_pos += take;
        }
        dst_pos == dst.len()
    }

    fn write_bytes(&mut self, gpa: u64, src: &[u8]) -> bool {
        let Some(mut rem_off) = self.checked_bounds(gpa, src.len()) else {
            return false;
        };
        let mut src_pos = 0usize;
        for chunk in self.0.iter_mut() {
            if src_pos >= src.len() {
                break;
            }
            if rem_off >= chunk.len() {
                rem_off -= chunk.len();
                continue;
            }
            let take = (src.len() - src_pos).min(chunk.len() - rem_off);
            chunk[rem_off..rem_off + take].copy_from_slice(&src[src_pos..src_pos + take]);
            rem_off = 0;
            src_pos += take;
        }
        src_pos == src.len()
    }

    fn fill_zero(&mut self, gpa: u64, len: usize) -> bool {
        let Some(mut rem_off) = self.checked_bounds(gpa, len) else {
            return false;
        };
        let mut rem_len = len;
        for chunk in self.0.iter_mut() {
            if rem_len == 0 {
                break;
            }
            if rem_off >= chunk.len() {
                rem_off -= chunk.len();
                continue;
            }
            let take = rem_len.min(chunk.len() - rem_off);
            chunk[rem_off..rem_off + take].fill(0);
            rem_off = 0;
            rem_len -= take;
        }
        rem_len == 0
    }
}

/// Translates a guest virtual (linear) address `gva` to a guest physical address
/// according to `vcpu`'s active x86 paging mode:
/// - `CR0.PG == 0`: flat identity (`gva`)
/// - 64-bit Long Mode (`EFER.LMA != 0 && CR4.PAE != 0`): 4-level walk (4 KiB / 2 MiB / 1 GiB)
/// - 32-bit PAE (`CR4.PAE != 0`): 3-level walk (4 KiB / 2 MiB)
/// - 32-bit Legacy (`CR4.PAE == 0`): 2-level walk (4 KiB / 4 MiB)
pub fn translate_gva(mem: &dyn GuestMem, vcpu: &VmVcpuState, gva: u64) -> Option<u64> {
    if (vcpu.cr0 & CR0_PG) == 0 {
        return Some(gva);
    }
    let pae = (vcpu.cr4 & CR4_PAE) != 0;
    let lma = (vcpu.efer & EFER_LMA) != 0;

    if lma && pae {
        translate_long_mode_4level(mem, vcpu.cr3, gva)
    } else if pae {
        translate_pae_32(mem, vcpu.cr3, gva)
    } else {
        translate_legacy_32(mem, vcpu.cr3, vcpu.cr4, gva)
    }
}

fn translate_long_mode_4level(mem: &dyn GuestMem, cr3: u64, gva: u64) -> Option<u64> {
    // Enforce 48-bit canonical address sign extension (bits 63:48 match bit 47).
    let top = gva >> 47;
    if top != 0 && top != 0x1_FFFF {
        return None;
    }

    let pml4_base = cr3 & ADDR_MASK_52;
    let pml4_idx = (gva >> 39) & 0x1FF;
    let pml4e = mem.read_u64(pml4_base.checked_add(pml4_idx * 8)?)?;
    if (pml4e & PTE_PRESENT) == 0 {
        return None;
    }

    let pdpt_base = pml4e & ADDR_MASK_52;
    let pdpt_idx = (gva >> 30) & 0x1FF;
    let pdpte = mem.read_u64(pdpt_base.checked_add(pdpt_idx * 8)?)?;
    if (pdpte & PTE_PRESENT) == 0 {
        return None;
    }
    if (pdpte & PTE_PS) != 0 {
        return Some((pdpte & PAGE_1G_MASK) | (gva & 0x3FFF_FFFF));
    }

    let pd_base = pdpte & ADDR_MASK_52;
    let pd_idx = (gva >> 21) & 0x1FF;
    let pde = mem.read_u64(pd_base.checked_add(pd_idx * 8)?)?;
    if (pde & PTE_PRESENT) == 0 {
        return None;
    }
    if (pde & PTE_PS) != 0 {
        return Some((pde & PAGE_2M_MASK) | (gva & 0x001F_FFFF));
    }

    let pt_base = pde & ADDR_MASK_52;
    let pt_idx = (gva >> 12) & 0x1FF;
    let pte = mem.read_u64(pt_base.checked_add(pt_idx * 8)?)?;
    if (pte & PTE_PRESENT) == 0 {
        return None;
    }
    Some((pte & ADDR_MASK_52) | (gva & 0xFFF))
}

fn translate_pae_32(mem: &dyn GuestMem, cr3: u64, gva: u64) -> Option<u64> {
    let la = gva & 0xFFFF_FFFF;
    let pdpt_base = cr3 & 0xFFFF_FFE0;
    let pdpt_idx = (la >> 30) & 0x3;
    let pdpte = mem.read_u64(pdpt_base.checked_add(pdpt_idx * 8)?)?;
    if (pdpte & PTE_PRESENT) == 0 {
        return None;
    }

    let pd_base = pdpte & ADDR_MASK_52;
    let pd_idx = (la >> 21) & 0x1FF;
    let pde = mem.read_u64(pd_base.checked_add(pd_idx * 8)?)?;
    if (pde & PTE_PRESENT) == 0 {
        return None;
    }
    if (pde & PTE_PS) != 0 {
        return Some((pde & PAGE_2M_MASK) | (la & 0x001F_FFFF));
    }

    let pt_base = pde & ADDR_MASK_52;
    let pt_idx = (la >> 12) & 0x1FF;
    let pte = mem.read_u64(pt_base.checked_add(pt_idx * 8)?)?;
    if (pte & PTE_PRESENT) == 0 {
        return None;
    }
    Some((pte & ADDR_MASK_52) | (la & 0xFFF))
}

fn translate_legacy_32(mem: &dyn GuestMem, cr3: u64, cr4: u64, gva: u64) -> Option<u64> {
    let la = gva & 0xFFFF_FFFF;
    let pd_base = cr3 & 0xFFFF_F000;
    let pd_idx = (la >> 22) & 0x3FF;
    let pde = mem.read_u32(pd_base.checked_add(pd_idx * 4)?)?;
    if (u64::from(pde) & PTE_PRESENT) == 0 {
        return None;
    }
    if (cr4 & CR4_PSE) != 0 && (u64::from(pde) & PTE_PS) != 0 {
        // 4 MiB page (with optional PSE-36 high bits in PDE[20:13]).
        let base_lo = u64::from(pde & 0xFFC0_0000);
        let base_hi = u64::from((pde >> 13) & 0xFF) << 32;
        return Some(base_hi | base_lo | (la & 0x003F_FFFF));
    }

    let pt_base = u64::from(pde & 0xFFFF_F000);
    let pt_idx = (la >> 12) & 0x3FF;
    let pte = mem.read_u32(pt_base.checked_add(pt_idx * 4)?)?;
    if (u64::from(pte) & PTE_PRESENT) == 0 {
        return None;
    }
    Some(u64::from(pte & 0xFFFF_F000) | (la & 0xFFF))
}

/// Fetches up to 15 instruction bytes starting at `vcpu.cs_base.wrapping_add(vcpu.rip)`
/// across guest page tables (including 64-bit high-half kernel addresses and cross-4KiB
/// page boundaries). Returns the number of valid bytes copied into `out[..n]`.
pub fn fetch_guest_insn(
    mem: &dyn GuestMem,
    vcpu: &VmVcpuState,
    out: &mut [u8; MAX_X86_INSN_LEN],
) -> Option<usize> {
    let start_gva = vcpu.cs_base.wrapping_add(vcpu.rip);
    let first_gpa = translate_gva(mem, vcpu, start_gva)?;
    let total = mem.total_len() as u64;
    if first_gpa >= total {
        return None;
    }

    let page_rem = (4096 - (start_gva & 0xFFF) as usize).min(MAX_X86_INSN_LEN);
    let first_len = page_rem.min((total - first_gpa) as usize);
    if first_len == 0 || !mem.read_bytes(first_gpa, &mut out[..first_len]) {
        return None;
    }

    let mut fetched = first_len;
    if fetched < MAX_X86_INSN_LEN {
        let next_gva = start_gva.wrapping_add(fetched as u64);
        if let Some(second_gpa) = translate_gva(mem, vcpu, next_gva)
            && second_gpa < total
        {
            let rem = (MAX_X86_INSN_LEN - fetched).min((total - second_gpa) as usize);
            if rem > 0 && mem.read_bytes(second_gpa, &mut out[fetched..fetched + rem]) {
                fetched += rem;
            }
        }
    }
    Some(fetched)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn chunked_guest_mem_reads_writes_and_zeros_across_4mib_chunk_boundaries() {
        let mut c0 = vec![0u8; 4 * 1024 * 1024];
        let mut c1 = vec![0u8; 4 * 1024 * 1024];
        let mut c2 = vec![0u8; 4 * 1024 * 1024];
        let mut chunks: [&mut [u8]; 3] = [&mut c0, &mut c1, &mut c2];
        let mut mem = ChunkedGuestMem::new(&mut chunks);

        assert_eq!(mem.total_len(), 12 * 1024 * 1024);

        // Straddle the 4 MiB boundary between chunk 0 and chunk 1.
        let boundary = 4 * 1024 * 1024 - 4;
        let payload = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        assert!(mem.write_bytes(boundary as u64, &payload));
        assert_eq!(mem.read_u64(boundary as u64), Some(0x8877_6655_4433_2211));

        let mut readback = [0u8; 8];
        assert!(mem.read_bytes(boundary as u64, &mut readback));
        assert_eq!(readback, payload);

        // Out-of-bounds write must fail cleanly without mutating the tail of chunk 2.
        let near_end = (12 * 1024 * 1024 - 2) as u64;
        assert!(mem.write_u16(near_end, 0xABCD));
        assert!(!mem.write_u32(near_end, 0xDEAD_BEEF));
        assert_eq!(mem.read_u16(near_end), Some(0xABCD));

        assert!(mem.fill_zero(boundary as u64, 8));
        assert_eq!(mem.read_u64(boundary as u64), Some(0));
    }

    #[test]
    fn translate_gva_supports_long_mode_4k_2m_and_1g_pages_plus_high_half_kernel() {
        let mut ram = vec![0u8; 0x2_0000];
        let mut mem = SliceGuestMem::new(&mut ram);

        // Page tables: PML4 @ 0x1000, PDPT_LO @ 0x2000, PD_LO @ 0x3000, PT_LO @ 0x4000,
        // PDPT_HI @ 0x5000, PD_HI @ 0x6000, PT_HI @ 0x7000.
        let pml4 = 0x1000u64;
        let pdpt_lo = 0x2000u64;
        let pd_lo = 0x3000u64;
        let pt_lo = 0x4000u64;
        let pdpt_hi = 0x5000u64;
        let pd_hi = 0x6000u64;
        let pt_hi = 0x7000u64;

        // Low half: PML4[0] -> PDPT_LO
        assert!(mem.write_u64(pml4, pdpt_lo | 0x3));
        // PDPT_LO[0] -> PD_LO
        assert!(mem.write_u64(pdpt_lo, pd_lo | 0x3));
        // PDPT_LO[1] -> 1 GiB huge page at GPA 0x4000_0000
        assert!(mem.write_u64(pdpt_lo + 8, 0x4000_0000 | 0x83));
        // PD_LO[0] -> PT_LO
        assert!(mem.write_u64(pd_lo, pt_lo | 0x3));
        // PD_LO[2] -> 2 MiB huge page at GPA 0x0060_0000
        assert!(mem.write_u64(pd_lo + 16, 0x0060_0000 | 0x83));
        // PT_LO[5] -> 4 KiB page at GPA 0x0001_5000
        assert!(mem.write_u64(pt_lo + 5 * 8, 0x0001_5000 | 0x3));

        // High half Linux kernel mapping: 0xffffffff81000000 (PML4[511], PDPT[510], PD[8], PT[0..2])
        assert!(mem.write_u64(pml4 + 511 * 8, pdpt_hi | 0x3));
        assert!(mem.write_u64(pdpt_hi + 510 * 8, pd_hi | 0x3));
        assert!(mem.write_u64(pd_hi + 8 * 8, pt_hi | 0x3));
        // Map 0xffffffff81000000 -> GPA 0x0000_A000 and 0xffffffff81001000 -> GPA 0x0000_D000
        assert!(mem.write_u64(pt_hi, 0x0000_A000 | 0x3));
        assert!(mem.write_u64(pt_hi + 8, 0x0000_D000 | 0x3));

        // Place a 12-byte instruction sequence straddling 0xffffffff81000ff8..0xffffffff81001004
        assert!(mem.write_bytes(
            0x0000_AFF8,
            &[0x48, 0x8B, 0x87, 0x10, 0x00, 0x00, 0x00, 0x90]
        ));
        assert!(mem.write_bytes(0x0000_D000, &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x12]));

        let mut vcpu = VmVcpuState::new_long_mode(0xFFFF_FFFF_8100_0FF8, 0x8000, pml4);

        // 4 KiB page
        assert_eq!(translate_gva(&mem, &vcpu, 0x5123), Some(0x0001_5123));
        // 2 MiB page (GVA 0x0040_1234 -> PD[2] -> 0x0060_1234)
        assert_eq!(translate_gva(&mem, &vcpu, 0x0040_1234), Some(0x0060_1234));
        // 1 GiB page (GVA 0x4123_4567 -> PDPT[1] -> 0x4123_4567)
        assert_eq!(translate_gva(&mem, &vcpu, 0x4123_4567), Some(0x4123_4567));
        // Non-present page returns None; non-canonical address returns None.
        assert_eq!(translate_gva(&mem, &vcpu, 0x9000), None);
        assert_eq!(translate_gva(&mem, &vcpu, 0x0001_0000_0000_0000), None);

        // Cross-4KiB-page instruction fetch at 0xffffffff81000ff8!
        let mut insn = [0u8; 15];
        assert_eq!(fetch_guest_insn(&mem, &vcpu, &mut insn), Some(15));
        assert_eq!(
            &insn[..8],
            &[0x48, 0x8B, 0x87, 0x10, 0x00, 0x00, 0x00, 0x90]
        );
        assert_eq!(&insn[8..15], &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x12]);

        // Unpaged CR0.PG == 0 returns flat identity.
        vcpu.cr0 &= !CR0_PG;
        assert_eq!(translate_gva(&mem, &vcpu, 0xDEAD_BEEF), Some(0xDEAD_BEEF));
    }

    #[test]
    fn translate_gva_supports_32bit_pae_and_legacy_4k_2m_4m_pages() {
        let mut ram = vec![0u8; 0x2_0000];
        let mut mem = SliceGuestMem::new(&mut ram);

        // --- 32-bit PAE ---
        let pae_pdpt = 0x1000u64;
        let pae_pd = 0x2000u64;
        let pae_pt = 0x3000u64;
        assert!(mem.write_u64(pae_pdpt + 8, pae_pd | 0x1)); // PDPT[1] -> GVA 0x4000_0000..
        assert!(mem.write_u64(pae_pd, pae_pt | 0x3)); // PD[0] -> 4 KiB
        assert!(mem.write_u64(pae_pd + 8, 0x0120_0000 | 0x83)); // PD[1] -> 2 MiB
        assert!(mem.write_u64(pae_pt + 2 * 8, 0x0001_9000 | 0x3)); // PT[2] -> 4 KiB

        let mut v_pae = VmVcpuState::new_protected_mode(0x4000_2000, 0x8000);
        v_pae.cr0 |= CR0_PG;
        v_pae.cr4 |= CR4_PAE;
        v_pae.cr3 = pae_pdpt;
        v_pae.efer = 0;

        assert_eq!(translate_gva(&mem, &v_pae, 0x4000_2ABC), Some(0x0001_9ABC));
        assert_eq!(translate_gva(&mem, &v_pae, 0x4021_2345), Some(0x0121_2345));
        assert_eq!(translate_gva(&mem, &v_pae, 0x8000_0000), None);

        // --- 32-bit Legacy (4 KiB + 4 MiB PSE) ---
        let leg_pd = 0x5000u64;
        let leg_pt = 0x6000u64;
        assert!(mem.write_u32(leg_pd, (leg_pt as u32) | 0x3)); // PD[0] -> PT
        assert!(mem.write_u32(leg_pd + 4, 0x0240_0000 | 0x83)); // PD[1] -> 4 MiB page @ 0x0240_0000
        assert!(mem.write_u32(leg_pt + 3 * 4, 0x0001_C000 | 0x3)); // PT[3] -> 4 KiB

        let mut v_leg = VmVcpuState::new_protected_mode(0x3000, 0x8000);
        v_leg.cr0 |= CR0_PG;
        v_leg.cr4 = CR4_PSE; // PAE=0, PSE=1
        v_leg.cr3 = leg_pd;
        v_leg.efer = 0;

        assert_eq!(translate_gva(&mem, &v_leg, 0x0000_3456), Some(0x0001_C456));
        assert_eq!(translate_gva(&mem, &v_leg, 0x0052_3456), Some(0x0252_3456));
        assert_eq!(translate_gva(&mem, &v_leg, 0x0080_0000), None);
    }
}
