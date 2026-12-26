// SPDX-License-Identifier: Apache-2.0
//! Safe `#![forbid(unsafe_code)]` ELF64 `PT_INTERP` probe for supervisor dynamic-ELF routing.
#![forbid(unsafe_code)]

use alloc::string::String;

const EHDR_SIZE: usize = 64;
const PHDR_SIZE: usize = 56;
const PT_INTERP: u32 = 3;
const MAX_PHDRS: u16 = 64;
const MAX_INTERP_PATH: usize = 96;

fn rd_u16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}
fn rd_u32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}
fn rd_u64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

/// Safely extracts and validates a `PT_INTERP` interpreter path from an ELF64 header probe.
///
/// Only accepts strictly bounded ASCII-printable paths under `"/lib/"` with no `".."`
/// traversal and length `<= 96` bytes; returns `None` for static or malformed images.
pub(super) fn extract_pt_interp(elf: &[u8]) -> Option<String> {
    if elf.len() < EHDR_SIZE
        || elf[0..4] != [0x7f, b'E', b'L', b'F']
        || elf[4] != 2
        || elf[5] != 1
        || elf[6] != 1
    {
        return None;
    }
    let e_phoff = usize::try_from(rd_u64(elf, 32)?).ok()?;
    let e_phentsize = usize::from(rd_u16(elf, 54)?);
    let e_phnum = rd_u16(elf, 56)?;
    if e_phentsize != PHDR_SIZE || e_phnum == 0 || e_phnum > MAX_PHDRS {
        return None;
    }
    let mut found: Option<String> = None;
    for i in 0..usize::from(e_phnum) {
        let ph_off = e_phoff.checked_add(i.checked_mul(PHDR_SIZE)?)?;
        let ph = elf.get(ph_off..ph_off.checked_add(PHDR_SIZE)?)?;
        if rd_u32(ph, 0)? != PT_INTERP {
            continue;
        }
        if found.is_some() {
            return None;
        }
        let p_offset = usize::try_from(rd_u64(ph, 8)?).ok()?;
        let p_filesz = usize::try_from(rd_u64(ph, 32)?).ok()?;
        if p_filesz == 0 || p_filesz > MAX_INTERP_PATH + 1 {
            return None;
        }
        let raw = elf.get(p_offset..p_offset.checked_add(p_filesz)?)?;
        let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
        if trimmed.is_empty()
            || trimmed.len() > MAX_INTERP_PATH
            || trimmed.iter().any(|&b| !(0x20..=0x7e).contains(&b))
        {
            return None;
        }
        let path = core::str::from_utf8(trimmed).ok()?;
        if !path.starts_with("/lib/") || path.len() <= "/lib/".len() || path.contains("..") {
            return None;
        }
        found = Some(String::from(path));
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{vec, vec::Vec};

    fn make_elf(interp: Option<&[u8]>) -> Vec<u8> {
        let mut buf = vec![0u8; 512];
        buf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        buf[4..7].copy_from_slice(&[2, 1, 1]);
        buf[32..40].copy_from_slice(&64u64.to_le_bytes());
        buf[54..56].copy_from_slice(&(PHDR_SIZE as u16).to_le_bytes());
        let phnum: u16 = if interp.is_some() { 2 } else { 1 };
        buf[56..58].copy_from_slice(&phnum.to_le_bytes());
        buf[64..68].copy_from_slice(&1u32.to_le_bytes());
        if let Some(path) = interp {
            let ph1 = 64 + PHDR_SIZE;
            buf[ph1..ph1 + 4].copy_from_slice(&PT_INTERP.to_le_bytes());
            buf[ph1 + 8..ph1 + 16].copy_from_slice(&256u64.to_le_bytes());
            buf[ph1 + 32..ph1 + 40].copy_from_slice(&(path.len() as u64).to_le_bytes());
            buf[256..256 + path.len()].copy_from_slice(path);
        }
        buf
    }

    #[test]
    fn extracts_valid_interp_and_rejects_static_traversal_and_truncated() {
        let dyn_elf = make_elf(Some(b"/lib/ld-rustic.so\0"));
        assert_eq!(
            extract_pt_interp(&dyn_elf).as_deref(),
            Some("/lib/ld-rustic.so")
        );
        assert_eq!(extract_pt_interp(&make_elf(None)), None);
        assert_eq!(
            extract_pt_interp(&make_elf(Some(b"/lib/../etc/passwd\0"))),
            None
        );
        assert_eq!(
            extract_pt_interp(&make_elf(Some(b"/bin/ld-rustic.so\0"))),
            None
        );
        assert_eq!(extract_pt_interp(&dyn_elf[..32]), None);
        assert_eq!(extract_pt_interp(&dyn_elf[..260]), None);
    }
}
