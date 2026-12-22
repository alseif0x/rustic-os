// SPDX-License-Identifier: Apache-2.0
//! ADR-0002 path and action capability confinement for VFS clients.

use alloc::string::String;
use alloc::vec::Vec;
use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

use crate::error::VfsError;
use crate::path::{assemble_path, is_within_prefix, normalize_path, validate_path_chars};

/// Explicit action-level rights granted to a VFS client session (ADR-0002).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VfsRights(u32);

impl VfsRights {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1);
    pub const WRITE: Self = Self(2);
    pub const CREATE: Self = Self(4);
    pub const DELETE: Self = Self(8);
    pub const SNAPSHOT: Self = Self(16);
    pub const ADMIN: Self = Self(32);
    pub const ALL: Self = Self(63);

    /// Returns the raw bitmask representation.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Constructs `VfsRights` only if all set bits are known rights.
    pub const fn from_bits(bits: u32) -> Option<Self> {
        if bits & !Self::ALL.0 != 0 {
            None
        } else {
            Some(Self(bits))
        }
    }

    /// Constructs `VfsRights`, discarding any unknown bits.
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & Self::ALL.0)
    }

    /// Returns `true` when no rights bits are set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` when `self` includes every bit in `required`.
    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    /// Returns the bitwise union of `self` and `other`.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns the bitwise intersection of `self` and `other`.
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Returns bits set in `self` that are not set in `other`.
    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

impl BitOr for VfsRights {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitOrAssign for VfsRights {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for VfsRights {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        self.intersection(rhs)
    }
}

impl BitAndAssign for VfsRights {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

/// Namespace and action capability root confining a client inside `prefix`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityRoot {
    pub prefix: String,
    pub rights: VfsRights,
}

impl CapabilityRoot {
    /// Creates a new `CapabilityRoot` after normalizing `prefix`.
    pub fn new(prefix: &str, rights: VfsRights) -> Result<Self, VfsError> {
        let normalized = normalize_path(prefix)?;
        Ok(Self {
            prefix: normalized,
            rights,
        })
    }

    /// Checks `required` rights and resolves `rel_or_abs` strictly inside `self.prefix`,
    /// rejecting prefix-sibling matches (e.g. `/work` vs `/workspace`) and `..` escapes.
    pub fn resolve_and_check(
        &self,
        rel_or_abs: &str,
        required: VfsRights,
    ) -> Result<String, VfsError> {
        if !self.rights.contains(required) {
            return Err(VfsError::Denied);
        }
        let norm_prefix = normalize_path(&self.prefix)?;
        validate_path_chars(rel_or_abs)?;

        let prefix_parts: Vec<&str> = if norm_prefix == "/" {
            Vec::new()
        } else {
            norm_prefix[1..].split('/').collect()
        };

        if rel_or_abs.starts_with('/') {
            let mut stack: Vec<&str> = Vec::new();
            for segment in rel_or_abs.split('/') {
                match segment {
                    "" | "." => {}
                    ".." => {
                        if stack.len() <= prefix_parts.len() {
                            return Err(VfsError::Denied);
                        }
                        stack.pop();
                    }
                    part => {
                        if stack.len() < prefix_parts.len() && part != prefix_parts[stack.len()] {
                            return Err(VfsError::Denied);
                        }
                        stack.push(part);
                    }
                }
            }
            if stack.len() < prefix_parts.len() {
                return Err(VfsError::Denied);
            }
            let resolved = assemble_path(&stack);
            if !is_within_prefix(&resolved, &norm_prefix) {
                return Err(VfsError::Denied);
            }
            Ok(resolved)
        } else {
            let mut rel_stack: Vec<&str> = Vec::new();
            for segment in rel_or_abs.split('/') {
                match segment {
                    "" | "." => {}
                    ".." => {
                        if rel_stack.pop().is_none() {
                            return Err(VfsError::Denied);
                        }
                    }
                    part => rel_stack.push(part),
                }
            }
            let mut full = prefix_parts;
            full.extend_from_slice(&rel_stack);
            Ok(assemble_path(&full))
        }
    }
}
