// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` POSIX USTAR `.tar` & `.tar.gz` archiver
//! and extractor with strict path-traversal rejection and anti-zip-bomb bounds.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::deflate::deflate_gzip;
use crate::inflate::{InflateError, inflate_gzip};

const TAR_BLOCK: usize = 512;
const MAX_TAR_ENTRIES: usize = 256;

/// One archived file or directory entry inside a POSIX USTAR tar stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TarEntry {
    pub path: String,
    pub is_dir: bool,
    pub mode: u32,
    pub data: Vec<u8>,
}

/// Errors produced by USTAR `.tar` / `.tar.gz` encoding or decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TarError {
    InvalidPath,
    PathTooLong,
    Truncated,
    InvalidHeader,
    ChecksumMismatch,
    TooManyEntries,
    Decompress(InflateError),
}

/// Validates and normalizes an archive member path, strictly rejecting absolute paths,
/// `..` traversal segments, NUL bytes, and empty paths.
pub fn sanitize_tar_path(raw: &str) -> Result<String, TarError> {
    if raw.is_empty() || raw.contains('\0') || raw.starts_with('/') {
        return Err(TarError::InvalidPath);
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains('\\') {
            return Err(TarError::InvalidPath);
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(TarError::InvalidPath);
    }
    Ok(parts.join("/"))
}

/// Encodes `entries` into a POSIX USTAR `.tar` byte stream (512-byte blocks + 1024-byte EOF).
pub fn encode_tar(entries: &[TarEntry]) -> Result<Vec<u8>, TarError> {
    let mut out = Vec::new();
    for entry in entries {
        let norm = sanitize_tar_path(&entry.path)?;
        let header_name = if entry.is_dir {
            format!("{norm}/")
        } else {
            norm
        };
        let (prefix, name) = split_ustar_name(&header_name)?;
        let size = if entry.is_dir { 0 } else { entry.data.len() };

        let mut hdr = [0u8; TAR_BLOCK];
        hdr[0..name.len()].copy_from_slice(name.as_bytes());
        write_octal(&mut hdr[100..108], u64::from(entry.mode & 0o7777));
        write_octal(&mut hdr[108..116], 0); // uid
        write_octal(&mut hdr[116..124], 0); // gid
        write_octal(&mut hdr[124..136], size as u64);
        write_octal(&mut hdr[136..148], 0); // deterministic mtime
        hdr[148..156].fill(b' ');
        hdr[156] = if entry.is_dir { b'5' } else { b'0' };
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        hdr[265..271].copy_from_slice(b"rustic");
        hdr[297..303].copy_from_slice(b"rustic");
        if !prefix.is_empty() {
            hdr[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
        }

        let checksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        write_checksum(&mut hdr[148..156], checksum);

        out.extend_from_slice(&hdr);
        if !entry.is_dir && size > 0 {
            out.extend_from_slice(&entry.data);
            let rem = size % TAR_BLOCK;
            if rem != 0 {
                out.resize(out.len() + (TAR_BLOCK - rem), 0);
            }
        }
    }
    // POSIX tar end-of-archive marker: two consecutive 512-byte zero blocks.
    out.resize(out.len() + TAR_BLOCK * 2, 0);
    Ok(out)
}

/// Decodes a POSIX USTAR `.tar` byte stream, strictly validating header checksums and paths.
pub fn decode_tar(bytes: &[u8]) -> Result<Vec<TarEntry>, TarError> {
    if bytes.len() < TAR_BLOCK || !bytes.len().is_multiple_of(TAR_BLOCK) {
        return Err(TarError::Truncated);
    }
    let mut out = Vec::new();
    let mut pos = 0usize;

    while pos + TAR_BLOCK <= bytes.len() {
        let hdr = &bytes[pos..pos + TAR_BLOCK];
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        if out.len() >= MAX_TAR_ENTRIES {
            return Err(TarError::TooManyEntries);
        }

        let stored_sum = parse_octal(&hdr[148..156]).ok_or(TarError::InvalidHeader)?;
        let mut computed = 0u64;
        for (i, &b) in hdr.iter().enumerate() {
            computed += if (148..156).contains(&i) {
                u64::from(b' ')
            } else {
                u64::from(b)
            };
        }
        if stored_sum != computed {
            return Err(TarError::ChecksumMismatch);
        }

        let name = read_cstr(&hdr[0..100])?;
        let prefix = read_cstr(&hdr[345..500])?;
        let full_raw = if prefix.is_empty() {
            String::from(name)
        } else {
            format!("{prefix}/{name}")
        };
        let path = sanitize_tar_path(&full_raw)?;
        let mode = parse_octal(&hdr[100..108]).unwrap_or(0o644) as u32;
        let size = usize::try_from(parse_octal(&hdr[124..136]).ok_or(TarError::InvalidHeader)?)
            .map_err(|_| TarError::InvalidHeader)?;
        let typeflag = hdr[156];

        pos += TAR_BLOCK;
        let padded = size.div_ceil(TAR_BLOCK).saturating_mul(TAR_BLOCK);
        let data_end = pos.checked_add(size).ok_or(TarError::Truncated)?;
        let next_pos = pos.checked_add(padded).ok_or(TarError::Truncated)?;
        if next_pos > bytes.len() {
            return Err(TarError::Truncated);
        }

        let is_dir = typeflag == b'5' || full_raw.ends_with('/');
        if matches!(typeflag, b'0' | 0 | b'5') {
            out.push(TarEntry {
                path,
                is_dir,
                mode,
                data: if is_dir {
                    Vec::new()
                } else {
                    bytes[pos..data_end].to_vec()
                },
            });
        }
        pos = next_pos;
    }

    Ok(out)
}

/// Encodes `entries` into a standard `.tar.gz` (USTAR + RFC 1952 gzip) archive.
pub fn encode_tar_gz(entries: &[TarEntry]) -> Result<Vec<u8>, TarError> {
    let tar = encode_tar(entries)?;
    Ok(deflate_gzip(&tar))
}

/// Decompresses and decodes a `.tar.gz` archive (bounded to `max_uncompressed` tar bytes).
pub fn decode_tar_gz(bytes: &[u8], max_uncompressed: usize) -> Result<Vec<TarEntry>, TarError> {
    let tar = inflate_gzip(bytes, max_uncompressed).map_err(TarError::Decompress)?;
    decode_tar(&tar)
}

fn split_ustar_name(path: &str) -> Result<(&str, &str), TarError> {
    if path.len() <= 100 {
        return Ok(("", path));
    }
    if path.len() > 255 {
        return Err(TarError::PathTooLong);
    }
    for (idx, ch) in path.char_indices() {
        if ch == '/' {
            let prefix = &path[..idx];
            let name = &path[idx + 1..];
            if prefix.len() <= 155 && !name.is_empty() && name.len() <= 100 {
                return Ok((prefix, name));
            }
        }
    }
    Err(TarError::PathTooLong)
}

fn write_octal(field: &mut [u8], value: u64) {
    let width = field.len().saturating_sub(1);
    let mut v = value;
    for slot in field[..width].iter_mut().rev() {
        *slot = b'0' + (v & 7) as u8;
        v >>= 3;
    }
    if let Some(last) = field.last_mut() {
        *last = 0;
    }
}

fn write_checksum(field: &mut [u8], value: u32) {
    let mut v = value;
    for slot in field[..6].iter_mut().rev() {
        *slot = b'0' + (v & 7) as u8;
        v >>= 3;
    }
    field[6] = 0;
    field[7] = b' ';
}

fn parse_octal(field: &[u8]) -> Option<u64> {
    let mut val = 0u64;
    let mut saw_digit = false;
    for &b in field {
        if b == 0 || b == b' ' {
            if saw_digit {
                break;
            }
            continue;
        }
        if !(b'0'..=b'7').contains(&b) {
            return None;
        }
        saw_digit = true;
        val = val.checked_mul(8)?.checked_add(u64::from(b - b'0'))?;
    }
    saw_digit.then_some(val)
}

fn read_cstr(field: &[u8]) -> Result<&str, TarError> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    core::str::from_utf8(&field[..end]).map_err(|_| TarError::InvalidHeader)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn tar_gz_roundtrip_files_and_dirs() {
        let entries = vec![
            TarEntry {
                path: String::from("project"),
                is_dir: true,
                mode: 0o755,
                data: Vec::new(),
            },
            TarEntry {
                path: String::from("project/readme.txt"),
                is_dir: false,
                mode: 0o644,
                data: b"Hello from RusticOS M44 tar.gz!\n".repeat(20),
            },
            TarEntry {
                path: String::from("project/empty.bin"),
                is_dir: false,
                mode: 0o644,
                data: Vec::new(),
            },
        ];

        let tgz = encode_tar_gz(&entries).expect("encode tar.gz");
        assert!(tgz.starts_with(&[0x1F, 0x8B, 0x08]));
        let decoded = decode_tar_gz(&tgz, 1024 * 1024).expect("decode tar.gz");
        assert_eq!(decoded, entries);
    }

    #[test]
    fn rejects_path_traversal_and_corrupt_headers() {
        let bad = vec![TarEntry {
            path: String::from("../etc/passwd"),
            is_dir: false,
            mode: 0o644,
            data: b"nope".to_vec(),
        }];
        assert_eq!(encode_tar_gz(&bad), Err(TarError::InvalidPath));
        assert_eq!(sanitize_tar_path("/abs/path"), Err(TarError::InvalidPath));

        let ok = encode_tar(&[TarEntry {
            path: String::from("ok.txt"),
            is_dir: false,
            mode: 0o644,
            data: b"abc".to_vec(),
        }])
        .expect("encode ok");
        let mut corrupt = ok.clone();
        corrupt[0] ^= 0x01;
        assert_eq!(decode_tar(&corrupt), Err(TarError::ChecksumMismatch));
    }
}
