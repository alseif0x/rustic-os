// SPDX-License-Identifier: Apache-2.0
//! Shared `#![no_std]` validation, digest, secret scrubbing, and `RusticFs<D>` tree helpers
//! for `data_ownership`.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::contains_forbidden_secret_or_grant;
use rustic_crypto::sha256;
use rustic_rusticfs::{BlockDevice, Error as FsError, FileKind, RusticFs, TreePath, TreeRef};

use super::{DataOwnershipError, SpaceId};

pub(crate) fn validate_space_id(space_id: SpaceId) -> Result<SpaceId, DataOwnershipError> {
    if space_id.raw() == 0 {
        return Err(DataOwnershipError::InvalidSpaceId);
    }
    Ok(space_id)
}

pub(crate) fn is_forbidden_coarse_tier(token: &str) -> bool {
    let lower = token.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "*" | "all" | "global" | "total" | "admin" | "low" | "medium" | "high" | "tier"
    )
}

pub(crate) fn validate_identifier(val: &str, kind: &'static str) -> Result<(), DataOwnershipError> {
    if val.is_empty()
        || val.len() > 128
        || val.contains('/')
        || val.contains('\\')
        || val.contains("..")
        || val.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return Err(DataOwnershipError::InvalidIdentifier(kind));
    }
    Ok(())
}

pub(crate) fn validate_iana_timezone(tz: &str) -> Result<(), DataOwnershipError> {
    if tz == "UTC" {
        return Ok(());
    }
    if tz.is_empty() || tz.len() > 64 || !tz.contains('/') || tz.contains("..") {
        return Err(DataOwnershipError::InvalidTimezone {
            timezone: tz.to_string(),
        });
    }
    let parts: Vec<&str> = tz.split('/').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return Err(DataOwnershipError::InvalidTimezone {
            timezone: tz.to_string(),
        });
    }
    let valid_area = matches!(
        parts[0],
        "Africa"
            | "America"
            | "Antarctica"
            | "Arctic"
            | "Asia"
            | "Atlantic"
            | "Australia"
            | "Etc"
            | "Europe"
            | "Indian"
            | "Pacific"
    );
    if !valid_area {
        return Err(DataOwnershipError::InvalidTimezone {
            timezone: tz.to_string(),
        });
    }
    for part in &parts[1..] {
        if part.is_empty()
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+'))
        {
            return Err(DataOwnershipError::InvalidTimezone {
                timezone: tz.to_string(),
            });
        }
    }
    Ok(())
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub(crate) fn contains_secret_or_private_marker(key_or_path: &str, bytes: &[u8]) -> bool {
    let lower_key = key_or_path.to_ascii_lowercase();
    let key_hits = [
        "password",
        "api_key",
        "apikey",
        "secret",
        "private_key",
        "access_token",
        "refresh_token",
        "bearer",
        "credential",
        "/vault",
        "keyring",
        ".pem",
        ".key",
    ];
    if key_hits.iter().any(|m| lower_key.contains(m)) {
        return true;
    }
    if let Ok(text) = core::str::from_utf8(bytes) {
        if contains_forbidden_secret_or_grant(text) {
            return true;
        }
        let lower_val = text.to_ascii_lowercase();
        let val_hits = [
            "begin private key",
            "begin rsa private key",
            "begin openssh private key",
            "bearer ",
            "password=",
            "api_key=",
            "secret_token=",
            "grant_token=",
        ];
        if val_hits.iter().any(|m| lower_val.contains(m)) {
            return true;
        }
    }
    false
}

pub(crate) fn live(path: &str) -> TreePath<'_> {
    TreePath::new(TreeRef::Live, path)
}

pub(crate) fn ensure_dir_tree<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    dir: &str,
    tick: u64,
) -> Result<(), DataOwnershipError> {
    let mut cur = String::new();
    for seg in dir.split('/').filter(|s| !s.is_empty()) {
        cur.push('/');
        cur.push_str(seg);
        if fs.stat(live(&cur)).is_err() {
            fs.mkdir(live(&cur), tick)?;
        }
    }
    Ok(())
}

pub(crate) fn write_live_file<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    path: &str,
    data: &[u8],
    tick: u64,
) -> Result<(), DataOwnershipError> {
    if let Some((parent, _)) = path.rsplit_once('/')
        && !parent.is_empty()
    {
        ensure_dir_tree(fs, parent, tick)?;
    }
    match fs.stat(live(path)) {
        Ok(st) if st.kind == FileKind::File => {
            fs.truncate(live(path), 0, tick)?;
        }
        Ok(_) => return Err(DataOwnershipError::Storage(FsError::IsDirectory)),
        Err(_) => {
            fs.create_file(live(path), tick)?;
        }
    }
    if !data.is_empty() {
        fs.write_at(live(path), 0, data, tick)?;
    }
    Ok(())
}

pub(crate) fn read_live_file<D: BlockDevice>(
    fs: &RusticFs<D>,
    path: &str,
) -> Result<Vec<u8>, DataOwnershipError> {
    let st = fs.stat(live(path))?;
    if st.kind != FileKind::File {
        return Err(DataOwnershipError::Storage(FsError::IsDirectory));
    }
    let len =
        usize::try_from(st.size).map_err(|_| DataOwnershipError::MalformedEncoding("size"))?;
    let mut buf = vec![0u8; len];
    if len > 0 {
        let mut offset = 0usize;
        while offset < len {
            let n = fs.read_at(live(path), offset as u64, &mut buf[offset..])?;
            if n == 0 {
                break;
            }
            offset += n;
        }
        buf.truncate(offset);
    }
    Ok(buf)
}

pub(crate) fn remove_tree_recursive<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    path: &str,
    tick: u64,
) -> Result<usize, DataOwnershipError> {
    let Ok(st) = fs.stat(live(path)) else {
        return Ok(0);
    };
    if st.kind == FileKind::File {
        fs.unlink(live(path), tick)?;
        return Ok(1);
    }
    let mut removed = 0usize;
    if st.kind == FileKind::Directory {
        let entries = fs.readdir(live(path))?;
        for entry in entries {
            let child = if path == "/" {
                format!("/{}", entry.name)
            } else {
                format!("{}/{}", path, entry.name)
            };
            removed += remove_tree_recursive(fs, &child, tick)?;
        }
        fs.rmdir(live(path), tick)?;
    }
    Ok(removed)
}

pub(crate) fn count_files_under<D: BlockDevice>(
    fs: &RusticFs<D>,
    path: &str,
) -> Result<usize, DataOwnershipError> {
    let Ok(st) = fs.stat(live(path)) else {
        return Ok(0);
    };
    if st.kind == FileKind::File {
        return Ok(1);
    }
    let mut total = 0usize;
    if st.kind == FileKind::Directory {
        for entry in fs.readdir(live(path))? {
            total += count_files_under(fs, &format!("{path}/{}", entry.name))?;
        }
    }
    Ok(total)
}

pub(crate) fn sum_file_bytes_under<D: BlockDevice>(
    fs: &RusticFs<D>,
    path: &str,
) -> Result<u64, DataOwnershipError> {
    let Ok(st) = fs.stat(live(path)) else {
        return Ok(0);
    };
    if st.kind == FileKind::File {
        return Ok(st.size);
    }
    let mut total = 0u64;
    if st.kind == FileKind::Directory {
        for entry in fs.readdir(live(path))? {
            total += sum_file_bytes_under(fs, &format!("{path}/{}", entry.name))?;
        }
    }
    Ok(total)
}
