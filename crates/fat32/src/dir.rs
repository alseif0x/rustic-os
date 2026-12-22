// SPDX-License-Identifier: Apache-2.0
//! FAT32 8.3 short-name and VFAT Long File Name (LFN) directory codec and slot manager.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::block::{SECTOR_SIZE, SectorDevice};
use crate::bpb::{Bpb, FsInfo};
use crate::error::Error;
use crate::fat;

/// Size of a single FAT directory entry slot in bytes.
pub const DIR_ENTRY_SIZE: usize = 32;
/// Maximum VFAT long filename length in UTF-16 code units.
pub const MAX_LFN_UTF16_LEN: usize = 255;

/// FAT file attribute bits.
pub const ATTR_READ_ONLY: u8 = 0x01;
pub const ATTR_HIDDEN: u8 = 0x02;
pub const ATTR_SYSTEM: u8 = 0x04;
pub const ATTR_VOLUME_ID: u8 = 0x08;
pub const ATTR_DIRECTORY: u8 = 0x10;
pub const ATTR_ARCHIVE: u8 = 0x20;
pub const ATTR_LONG_NAME: u8 = ATTR_READ_ONLY | ATTR_HIDDEN | ATTR_SYSTEM | ATTR_VOLUME_ID;
pub const ATTR_LONG_NAME_MASK: u8 =
    ATTR_READ_ONLY | ATTR_HIDDEN | ATTR_SYSTEM | ATTR_VOLUME_ID | ATTR_DIRECTORY | ATTR_ARCHIVE;

const DELETED_MARKER: u8 = 0xE5;
const LFN_LAST_FLAG: u8 = 0x40;
const LFN_CHARS_PER_ENTRY: usize = 13;

/// Parsed directory entry including on-disk slot range for in-place updates and deletion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawDirEntry {
    pub name: String,
    pub short_name: [u8; 11],
    pub attr: u8,
    pub first_cluster: u32,
    pub file_size: u32,
    pub first_slot: usize,
    pub short_slot: usize,
}

impl RawDirEntry {
    /// Returns whether this entry is a directory.
    pub const fn is_dir(&self) -> bool {
        (self.attr & ATTR_DIRECTORY) != 0
    }

    /// Formats the 8.3 short name into a displayable uppercase ASCII string.
    pub fn short_name_string(&self) -> String {
        format_short_name(&self.short_name, 0)
    }
}

/// Computes the standard VFAT 8-bit checksum over an 11-byte 8.3 short name.
pub fn short_name_checksum(short_name: &[u8; 11]) -> u8 {
    let mut sum = 0u8;
    for &byte in short_name {
        sum = sum.rotate_right(1).wrapping_add(byte);
    }
    sum
}

/// Formats an 11-byte 8.3 directory name, optionally applying Windows NT lowercase flags.
pub fn format_short_name(short: &[u8; 11], nt_res: u8) -> String {
    let mut base_bytes = [0u8; 8];
    base_bytes.copy_from_slice(&short[0..8]);
    if base_bytes[0] == 0x05 {
        base_bytes[0] = DELETED_MARKER;
    }
    let base_len = base_bytes
        .iter()
        .rposition(|&b| b != b' ')
        .map_or(0, |idx| idx + 1);
    let ext_len = short[8..11]
        .iter()
        .rposition(|&b| b != b' ')
        .map_or(0, |idx| idx + 1);

    let lower_base = (nt_res & 0x08) != 0;
    let lower_ext = (nt_res & 0x10) != 0;

    let mut out = String::with_capacity(base_len + if ext_len > 0 { 1 + ext_len } else { 0 });
    for &b in &base_bytes[..base_len] {
        let ch = if lower_base {
            b.to_ascii_lowercase()
        } else {
            b
        };
        out.push(ch as char);
    }
    if ext_len > 0 {
        out.push('.');
        for &b in &short[8..8 + ext_len] {
            let ch = if lower_ext { b.to_ascii_lowercase() } else { b };
            out.push(ch as char);
        }
    }
    out
}

/// Case-insensitive filename matching per FAT32/VFAT semantics.
pub fn names_match(a: &str, b: &str) -> bool {
    if a.is_ascii() && b.is_ascii() {
        a.eq_ignore_ascii_case(b)
    } else {
        a.to_lowercase() == b.to_lowercase()
    }
}

/// Validates a single FAT32/VFAT filename component.
pub fn validate_filename(name: &str) -> Result<(), Error> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(Error::InvalidName);
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(Error::InvalidName);
    }
    let utf16_len = name.encode_utf16().count();
    if !(1..=MAX_LFN_UTF16_LEN).contains(&utf16_len) {
        return Err(Error::InvalidName);
    }
    for ch in name.chars() {
        if (ch as u32) <= 0x1F
            || matches!(
                ch,
                '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' | '\x7F'
            )
        {
            return Err(Error::InvalidName);
        }
    }
    Ok(())
}

fn is_valid_short_upper_byte(b: u8) -> bool {
    b.is_ascii_uppercase()
        || b.is_ascii_digit()
        || matches!(
            b,
            b'$' | b'%'
                | b'\''
                | b'-'
                | b'_'
                | b'@'
                | b'~'
                | b'`'
                | b'!'
                | b'('
                | b')'
                | b'{'
                | b'}'
                | b'^'
                | b'#'
                | b'&'
        )
}

fn try_strict_short_name(name: &str) -> Option<[u8; 11]> {
    if !name.is_ascii() || name.starts_with('.') {
        return None;
    }
    let (base, ext) = match name.find('.') {
        Some(dot) => {
            let rest = &name[dot + 1..];
            if rest.contains('.') || rest.is_empty() {
                return None;
            }
            (&name[..dot], rest)
        }
        None => (name, ""),
    };
    if base.is_empty() || base.len() > 8 || ext.len() > 3 {
        return None;
    }
    if !base.bytes().all(is_valid_short_upper_byte) || !ext.bytes().all(is_valid_short_upper_byte) {
        return None;
    }
    let mut out = [b' '; 11];
    out[..base.len()].copy_from_slice(base.as_bytes());
    out[8..8 + ext.len()].copy_from_slice(ext.as_bytes());
    Some(out)
}

/// Generates an 11-byte 8.3 short name and indicates whether VFAT LFN entries are required.
pub fn generate_short_name(name: &str, existing: &[[u8; 11]]) -> Result<([u8; 11], bool), Error> {
    validate_filename(name)?;

    if let Some(strict) = try_strict_short_name(name)
        && !existing.contains(&strict)
    {
        return Ok((strict, false));
    }

    let trimmed = name.trim_start_matches(['.', ' ']);
    let (raw_base, raw_ext) = match trimmed.rfind('.') {
        Some(dot) if dot > 0 => (&trimmed[..dot], &trimmed[dot + 1..]),
        _ => (trimmed, ""),
    };

    let mut base_clean = Vec::new();
    for ch in raw_base.chars() {
        if ch == '.' || ch == ' ' {
            continue;
        }
        let b = if ch.is_ascii() {
            let up = (ch as u8).to_ascii_uppercase();
            if is_valid_short_upper_byte(up) {
                up
            } else {
                b'_'
            }
        } else {
            b'_'
        };
        base_clean.push(b);
    }
    if base_clean.is_empty() {
        base_clean.push(b'_');
    }

    let mut ext_clean = [b' '; 3];
    let mut ext_idx = 0usize;
    for ch in raw_ext.chars() {
        if ext_idx >= 3 {
            break;
        }
        if ch == '.' || ch == ' ' {
            continue;
        }
        let b = if ch.is_ascii() {
            let up = (ch as u8).to_ascii_uppercase();
            if is_valid_short_upper_byte(up) {
                up
            } else {
                b'_'
            }
        } else {
            b'_'
        };
        ext_clean[ext_idx] = b;
        ext_idx += 1;
    }

    for suffix in 1u32..=999_999 {
        let mut digits = [0u8; 7];
        let mut digit_len = 0usize;
        let mut n = suffix;
        while n > 0 {
            digits[digit_len] = b'0' + (n % 10) as u8;
            n /= 10;
            digit_len += 1;
        }
        let tail_len = 1 + digit_len;
        let prefix_len = base_clean.len().min(8 - tail_len);

        let mut candidate = [b' '; 11];
        candidate[..prefix_len].copy_from_slice(&base_clean[..prefix_len]);
        candidate[prefix_len] = b'~';
        for (i, &digit) in digits[..digit_len].iter().rev().enumerate() {
            candidate[prefix_len + 1 + i] = digit;
        }
        candidate[8..11].copy_from_slice(&ext_clean);

        if !existing.contains(&candidate) {
            return Ok((candidate, true));
        }
    }

    Err(Error::NoSpace)
}

/// Encodes VFAT LFN directory slots in on-disk order (highest sequence number first).
pub fn encode_lfn_entries(name: &str, checksum: u8) -> Vec<[u8; DIR_ENTRY_SIZE]> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let count = units.len().div_ceil(LFN_CHARS_PER_ENTRY);
    let mut slots = Vec::with_capacity(count);

    for seq in (1..=count).rev() {
        let mut slot = [0u8; DIR_ENTRY_SIZE];
        let ord = (seq as u8) | if seq == count { LFN_LAST_FLAG } else { 0 };
        slot[0] = ord;
        slot[11] = ATTR_LONG_NAME;
        slot[12] = 0;
        slot[13] = checksum;
        slot[26] = 0;
        slot[27] = 0;

        let base = (seq - 1) * LFN_CHARS_PER_ENTRY;
        let mut chars = [0xFFFFu16; LFN_CHARS_PER_ENTRY];
        for (i, dst) in chars.iter_mut().enumerate() {
            let idx = base + i;
            if idx < units.len() {
                *dst = units[idx];
            } else if idx == units.len() {
                *dst = 0x0000;
            }
        }

        for (i, &ch) in chars[0..5].iter().enumerate() {
            let off = 1 + i * 2;
            slot[off..off + 2].copy_from_slice(&ch.to_le_bytes());
        }
        for (i, &ch) in chars[5..11].iter().enumerate() {
            let off = 14 + i * 2;
            slot[off..off + 2].copy_from_slice(&ch.to_le_bytes());
        }
        for (i, &ch) in chars[11..13].iter().enumerate() {
            let off = 28 + i * 2;
            slot[off..off + 2].copy_from_slice(&ch.to_le_bytes());
        }
        slots.push(slot);
    }

    slots
}

/// Encodes a standard 32-byte 8.3 directory entry.
pub fn encode_short_entry(
    short_name: &[u8; 11],
    attr: u8,
    first_cluster: u32,
    file_size: u32,
) -> [u8; DIR_ENTRY_SIZE] {
    let mut slot = [0u8; DIR_ENTRY_SIZE];
    slot[0..11].copy_from_slice(short_name);
    slot[11] = attr;
    let hi = ((first_cluster >> 16) as u16).to_le_bytes();
    let lo = ((first_cluster & 0xFFFF) as u16).to_le_bytes();
    slot[20..22].copy_from_slice(&hi);
    slot[26..28].copy_from_slice(&lo);
    slot[28..32].copy_from_slice(&file_size.to_le_bytes());
    slot
}

fn read_lfn_chunk(slot: &[u8]) -> [u16; LFN_CHARS_PER_ENTRY] {
    let mut out = [0u16; LFN_CHARS_PER_ENTRY];
    for (i, dst) in out[0..5].iter_mut().enumerate() {
        let off = 1 + i * 2;
        *dst = u16::from_le_bytes([slot[off], slot[off + 1]]);
    }
    for (i, dst) in out[5..11].iter_mut().enumerate() {
        let off = 14 + i * 2;
        *dst = u16::from_le_bytes([slot[off], slot[off + 1]]);
    }
    for (i, dst) in out[11..13].iter_mut().enumerate() {
        let off = 28 + i * 2;
        *dst = u16::from_le_bytes([slot[off], slot[off + 1]]);
    }
    out
}

/// Parses all active directory entries (with VFAT LFN reassembly) from raw directory bytes.
pub fn parse_entries(bytes: &[u8]) -> Vec<RawDirEntry> {
    let mut entries = Vec::new();
    let mut pending_lfn: Option<(usize, u8, u8, Vec<[u16; LFN_CHARS_PER_ENTRY]>)> = None;

    for (slot_idx, slot) in bytes.as_chunks::<DIR_ENTRY_SIZE>().0.iter().enumerate() {
        let first = slot[0];
        if first == 0x00 {
            break;
        }
        if first == DELETED_MARKER {
            pending_lfn = None;
            continue;
        }

        let attr = slot[11];
        if (attr & ATTR_LONG_NAME_MASK) == ATTR_LONG_NAME {
            let lfn_type = slot[12];
            let lfn_clus = u16::from_le_bytes([slot[26], slot[27]]);
            let seq = first & 0x3F;
            let is_last = (first & LFN_LAST_FLAG) != 0;
            let chksum = slot[13];

            if lfn_type != 0 || lfn_clus != 0 || !(1..=20).contains(&seq) {
                pending_lfn = None;
                continue;
            }
            let chunk = read_lfn_chunk(slot);
            if is_last {
                let mut chunks = vec![[0u16; LFN_CHARS_PER_ENTRY]; usize::from(seq)];
                chunks[usize::from(seq - 1)] = chunk;
                pending_lfn = Some((slot_idx, seq, chksum, chunks));
            } else if let Some((start_slot, expected_prev, prev_sum, mut chunks)) =
                pending_lfn.take()
                && seq + 1 == expected_prev
                && chksum == prev_sum
            {
                chunks[usize::from(seq - 1)] = chunk;
                pending_lfn = Some((start_slot, seq, prev_sum, chunks));
            }
            continue;
        }

        if (attr & ATTR_VOLUME_ID) != 0 {
            pending_lfn = None;
            continue;
        }

        let mut short_name = [0u8; 11];
        short_name.copy_from_slice(&slot[0..11]);
        let expected_sum = short_name_checksum(&short_name);

        let (name, first_slot) = match pending_lfn.take() {
            Some((lfn_start, last_seq, sum, chunks)) if last_seq == 1 && sum == expected_sum => {
                let mut units = Vec::with_capacity(chunks.len() * LFN_CHARS_PER_ENTRY);
                'collect: for chunk in &chunks {
                    for &unit in chunk {
                        if unit == 0x0000 {
                            break 'collect;
                        }
                        if unit != 0xFFFF {
                            units.push(unit);
                        }
                    }
                }
                let decoded = String::from_utf16_lossy(&units);
                if decoded.is_empty() {
                    (format_short_name(&short_name, slot[12]), slot_idx)
                } else {
                    (decoded, lfn_start)
                }
            }
            _ => (format_short_name(&short_name, slot[12]), slot_idx),
        };

        let clus_hi = u32::from(u16::from_le_bytes([slot[20], slot[21]]));
        let clus_lo = u32::from(u16::from_le_bytes([slot[26], slot[27]]));
        let first_cluster = ((clus_hi << 16) | clus_lo) & fat::FAT32_ENTRY_MASK;
        let file_size = u32::from_le_bytes([slot[28], slot[29], slot[30], slot[31]]);

        entries.push(RawDirEntry {
            name,
            short_name,
            attr,
            first_cluster,
            file_size,
            first_slot,
            short_slot: slot_idx,
        });
    }

    entries
}

/// Reads the entire byte stream and cluster chain of a directory.
pub fn read_dir_bytes<D: SectorDevice>(
    dev: &D,
    bpb: &Bpb,
    dir_cluster: u32,
) -> Result<(Vec<u32>, Vec<u8>), Error> {
    let chain = fat::chain_clusters(dev, bpb, dir_cluster)?;
    if chain.is_empty() {
        return Err(Error::Corrupt);
    }
    let cluster_size = bpb.cluster_size();
    let mut bytes = vec![0u8; chain.len() * cluster_size];
    let mut sec_buf = [0u8; SECTOR_SIZE];
    for (c_idx, &cluster) in chain.iter().enumerate() {
        let base_sec = bpb.cluster_to_sector(cluster)?;
        for s in 0..usize::from(bpb.sectors_per_cluster) {
            dev.read_sector(base_sec + s as u64, &mut sec_buf)?;
            let off = c_idx * cluster_size + s * SECTOR_SIZE;
            bytes[off..off + SECTOR_SIZE].copy_from_slice(&sec_buf);
        }
    }
    Ok((chain, bytes))
}

/// Reads a single 32-byte directory entry slot by logical slot index.
pub fn read_slot<D: SectorDevice>(
    dev: &D,
    bpb: &Bpb,
    chain: &[u32],
    slot_idx: usize,
) -> Result<[u8; DIR_ENTRY_SIZE], Error> {
    let byte_off = slot_idx * DIR_ENTRY_SIZE;
    let cluster_size = bpb.cluster_size();
    let chain_idx = byte_off / cluster_size;
    let in_cluster = byte_off % cluster_size;
    let cluster = *chain.get(chain_idx).ok_or(Error::Corrupt)?;
    let sec_num = bpb.cluster_to_sector(cluster)? + (in_cluster / SECTOR_SIZE) as u64;
    let sec_off = in_cluster % SECTOR_SIZE;
    let mut sector = [0u8; SECTOR_SIZE];
    dev.read_sector(sec_num, &mut sector)?;
    let mut slot = [0u8; DIR_ENTRY_SIZE];
    slot.copy_from_slice(&sector[sec_off..sec_off + DIR_ENTRY_SIZE]);
    Ok(slot)
}

/// Writes a single 32-byte directory entry slot by logical slot index.
pub fn write_slot<D: SectorDevice>(
    dev: &mut D,
    bpb: &Bpb,
    chain: &[u32],
    slot_idx: usize,
    slot: &[u8; DIR_ENTRY_SIZE],
) -> Result<(), Error> {
    let byte_off = slot_idx * DIR_ENTRY_SIZE;
    let cluster_size = bpb.cluster_size();
    let chain_idx = byte_off / cluster_size;
    let in_cluster = byte_off % cluster_size;
    let cluster = *chain.get(chain_idx).ok_or(Error::Corrupt)?;
    let sec_num = bpb.cluster_to_sector(cluster)? + (in_cluster / SECTOR_SIZE) as u64;
    let sec_off = in_cluster % SECTOR_SIZE;
    let mut sector = [0u8; SECTOR_SIZE];
    dev.read_sector(sec_num, &mut sector)?;
    sector[sec_off..sec_off + DIR_ENTRY_SIZE].copy_from_slice(slot);
    dev.write_sector(sec_num, &sector)
}

/// Locates a contiguous run of `needed` free/unused slots inside `bytes`, returning
/// `(start_slot, reached_end_of_dir)`.
fn find_free_slots(bytes: &[u8], needed: usize) -> Option<(usize, bool)> {
    let total_slots = bytes.len() / DIR_ENTRY_SIZE;
    let mut run_start = 0usize;
    let mut run_len = 0usize;
    let mut past_eod = false;

    for slot_idx in 0..total_slots {
        let first = bytes[slot_idx * DIR_ENTRY_SIZE];
        if past_eod || first == 0x00 || first == DELETED_MARKER {
            if first == 0x00 {
                past_eod = true;
            }
            if run_len == 0 {
                run_start = slot_idx;
            }
            run_len += 1;
            if run_len == needed {
                return Some((run_start, past_eod));
            }
        } else {
            run_len = 0;
        }
    }
    None
}

/// Appends a new file or directory entry (with VFAT LFN entries when needed) into `dir_cluster`.
#[allow(clippy::too_many_arguments)]
pub fn add_entry<D: SectorDevice>(
    dev: &mut D,
    bpb: &Bpb,
    fs_info: &mut FsInfo,
    dir_cluster: u32,
    name: &str,
    attr: u8,
    first_cluster: u32,
    file_size: u32,
) -> Result<RawDirEntry, Error> {
    validate_filename(name)?;
    let (mut chain, mut bytes) = read_dir_bytes(dev, bpb, dir_cluster)?;
    let existing_entries = parse_entries(&bytes);

    for entry in &existing_entries {
        if names_match(&entry.name, name) || names_match(&entry.short_name_string(), name) {
            return Err(Error::AlreadyExists);
        }
    }
    let existing_shorts: Vec<[u8; 11]> = existing_entries.iter().map(|e| e.short_name).collect();
    let (short_name, needs_lfn) = generate_short_name(name, &existing_shorts)?;

    let mut slots = if needs_lfn {
        encode_lfn_entries(name, short_name_checksum(&short_name))
    } else {
        Vec::new()
    };
    slots.push(encode_short_entry(
        &short_name,
        attr,
        first_cluster,
        file_size,
    ));

    let cluster_size = bpb.cluster_size();
    let (start_slot, touched_eod) = loop {
        if let Some(found) = find_free_slots(&bytes, slots.len()) {
            break found;
        }
        let last = *chain.last().ok_or(Error::Corrupt)?;
        let added = fat::allocate_cluster(dev, bpb, fs_info, Some(last), true)?;
        chain.push(added);
        bytes.resize(bytes.len() + cluster_size, 0);
    };

    for (offset, slot) in slots.iter().enumerate() {
        write_slot(dev, bpb, &chain, start_slot + offset, slot)?;
    }

    let total_slots = bytes.len() / DIR_ENTRY_SIZE;
    let after_slot = start_slot + slots.len();
    if touched_eod && after_slot < total_slots {
        write_slot(dev, bpb, &chain, after_slot, &[0u8; DIR_ENTRY_SIZE])?;
    }

    Ok(RawDirEntry {
        name: String::from(name),
        short_name,
        attr,
        first_cluster,
        file_size,
        first_slot: start_slot,
        short_slot: start_slot + slots.len() - 1,
    })
}

/// Marks all slots (`first_slot..=short_slot`) of a directory entry as deleted (`0xE5`).
pub fn delete_entry<D: SectorDevice>(
    dev: &mut D,
    bpb: &Bpb,
    chain: &[u32],
    first_slot: usize,
    short_slot: usize,
) -> Result<(), Error> {
    for slot_idx in first_slot..=short_slot {
        let mut slot = read_slot(dev, bpb, chain, slot_idx)?;
        slot[0] = DELETED_MARKER;
        write_slot(dev, bpb, chain, slot_idx, &slot)?;
    }
    Ok(())
}

/// Updates the starting cluster and file size fields in an existing 8.3 directory slot.
pub fn update_short_entry<D: SectorDevice>(
    dev: &mut D,
    bpb: &Bpb,
    chain: &[u32],
    short_slot: usize,
    first_cluster: u32,
    file_size: u32,
) -> Result<(), Error> {
    let mut slot = read_slot(dev, bpb, chain, short_slot)?;
    let hi = ((first_cluster >> 16) as u16).to_le_bytes();
    let lo = ((first_cluster & 0xFFFF) as u16).to_le_bytes();
    slot[20..22].copy_from_slice(&hi);
    slot[26..28].copy_from_slice(&lo);
    slot[28..32].copy_from_slice(&file_size.to_le_bytes());
    write_slot(dev, bpb, chain, short_slot, &slot)
}

/// Initializes a freshly zeroed subdirectory cluster with standard `.` and `..` entries.
pub fn init_directory_cluster<D: SectorDevice>(
    dev: &mut D,
    bpb: &Bpb,
    dir_cluster: u32,
    parent_cluster: u32,
) -> Result<(), Error> {
    let chain = [dir_cluster];
    let dot = encode_short_entry(b".          ", ATTR_DIRECTORY, dir_cluster, 0);
    let dotdot_cluster = if parent_cluster == bpb.root_cluster {
        0
    } else {
        parent_cluster
    };
    let dotdot = encode_short_entry(b"..         ", ATTR_DIRECTORY, dotdot_cluster, 0);
    write_slot(dev, bpb, &chain, 0, &dot)?;
    write_slot(dev, bpb, &chain, 1, &dotdot)
}

/// Updates a subdirectory's `..` cluster pointer after a cross-directory rename.
pub fn update_dotdot_cluster<D: SectorDevice>(
    dev: &mut D,
    bpb: &Bpb,
    dir_cluster: u32,
    new_parent_cluster: u32,
) -> Result<(), Error> {
    let (chain, bytes) = read_dir_bytes(dev, bpb, dir_cluster)?;
    let entries = parse_entries(&bytes);
    if let Some(dotdot) = entries.into_iter().find(|e| e.name == "..") {
        let target = if new_parent_cluster == bpb.root_cluster {
            0
        } else {
            new_parent_cluster
        };
        update_short_entry(dev, bpb, &chain, dotdot.short_slot, target, 0)?;
    }
    Ok(())
}
