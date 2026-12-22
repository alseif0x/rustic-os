// SPDX-License-Identifier: Apache-2.0
//! Canonical VFS path normalization and component-boundary prefix matching.

use alloc::string::String;
use alloc::vec::Vec;

use crate::error::VfsError;

/// Rejects NUL and ASCII control characters anywhere in a path string.
pub(crate) fn validate_path_chars(raw: &str) -> Result<(), VfsError> {
    if raw.is_empty() {
        return Err(VfsError::InvalidPath);
    }
    for ch in raw.chars() {
        if (ch as u32) <= 0x1F || ch == '\x7F' {
            return Err(VfsError::InvalidPath);
        }
    }
    Ok(())
}

/// Normalizes an absolute VFS path: requires a leading `/`, collapses repeated `/`,
/// resolves `.` and `..` safely without escaping `/`, and rejects NUL/control characters.
pub fn normalize_path(raw: &str) -> Result<String, VfsError> {
    validate_path_chars(raw)?;
    if !raw.starts_with('/') {
        return Err(VfsError::InvalidPath);
    }

    let mut stack: Vec<&str> = Vec::new();
    for segment in raw.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            part => stack.push(part),
        }
    }

    Ok(assemble_path(&stack))
}

/// Joins path segments into a canonical absolute path (`"/"` when empty).
pub(crate) fn assemble_path(components: &[&str]) -> String {
    if components.is_empty() {
        return String::from("/");
    }
    let total_len: usize = components.iter().map(|c| 1 + c.len()).sum();
    let mut out = String::with_capacity(total_len);
    for comp in components {
        out.push('/');
        out.push_str(comp);
    }
    out
}

/// Checks whether normalized absolute `path` lies inside normalized absolute `prefix`
/// on a strict component boundary (so `/work` never matches `/workspace`).
pub fn is_within_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    path == prefix || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
}

/// Splits a normalized non-root absolute path into `(parent, file_name)`.
pub fn split_parent_name(normalized: &str) -> Result<(&str, &str), VfsError> {
    if !normalized.starts_with('/') || normalized == "/" {
        return Err(VfsError::InvalidPath);
    }
    let slash = normalized.rfind('/').ok_or(VfsError::InvalidPath)?;
    let name = &normalized[slash + 1..];
    if name.is_empty() || name == "." || name == ".." {
        return Err(VfsError::InvalidPath);
    }
    let parent = if slash == 0 {
        "/"
    } else {
        &normalized[..slash]
    };
    Ok((parent, name))
}
