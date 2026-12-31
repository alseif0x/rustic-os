// SPDX-License-Identifier: Apache-2.0
//! Error types for Ed25519-signed RusticOS package verification, Application DNA validation,
//! atomic installation, dependency refcount removal, and rollback operations.

use core::fmt;

use rustic_crypto::CryptoError;

/// Errors returned by package codec, verification, installation, removal, and rollback operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PkgError {
    /// Package binary header, framing, UTF-8, or receipt metadata is malformed.
    InvalidFormat,
    /// Package format version is not supported.
    UnsupportedVersion,
    /// Signer Ed25519 public key is not in the caller's trusted key set.
    UntrustedSigner,
    /// Ed25519 signature over the canonical package header failed verification.
    InvalidSignature,
    /// SHA-256 digest over the canonical DNA or file table does not match its signed header.
    DigestMismatch,
    /// Package name, version string, source identity, or snapshot name violates safety rules.
    InvalidName,
    /// Package file path is relative, contains traversal/control bytes, duplicates, conflicts,
    /// or attempts to write into forbidden user-data/system namespaces.
    InvalidPath,
    /// Package exceeds maximum allowed file count, DNA size, or byte size bounds.
    TooLarge,
    /// Underlying [`crate::manager::PkgFs`] filesystem or snapshot operation failed.
    FsError,
    /// A CoW snapshot with the requested name already exists on disk.
    SnapshotExists,
    /// Filesystem write or removal failed and automatic pre-operation snapshot rollback also failed.
    RollbackFailed,
    /// A declared package dependency is not installed or does not satisfy its version window.
    DependencyMissing,
    /// Package cannot be removed because one or more installed packages still depend on it.
    DependencyInUse,
    /// Package ABI window (`abi_min..=abi_max`) does not include the host ABI version.
    IncompatibleAbi,
    /// Package target architecture is not compatible with the host architecture.
    IncompatibleArch,
    /// Upgrade package signer or pinned source identity does not match the installed origin.
    SourceMismatch,
    /// Embedded or standalone Application DNA failed fail-closed validation or migration checks.
    InvalidDna,
    /// Target package has no installed receipt under `/var/pkg`.
    NotInstalled,
    /// Clean Edition policy blocked installation of an AI/assistant/MCP package without opt-in.
    CleanEditionAiBlocked,
    /// Underlying cryptographic operation failed.
    Crypto(CryptoError),
}

impl From<CryptoError> for PkgError {
    fn from(err: CryptoError) -> Self {
        Self::Crypto(err)
    }
}

impl fmt::Display for PkgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat => f.write_str("malformed package format or metadata"),
            Self::UnsupportedVersion => f.write_str("unsupported package format version"),
            Self::UntrustedSigner => f.write_str("package signer key is not trusted"),
            Self::InvalidSignature => f.write_str("package Ed25519 signature verification failed"),
            Self::DigestMismatch => f.write_str("package payload SHA-256 digest mismatch"),
            Self::InvalidName => f.write_str("invalid package name, version, or snapshot name"),
            Self::InvalidPath => f.write_str("invalid or unsafe package file path"),
            Self::TooLarge => f.write_str("package exceeds size or file count limits"),
            Self::FsError => f.write_str("filesystem or snapshot operation failed"),
            Self::SnapshotExists => f.write_str("snapshot with requested name already exists"),
            Self::RollbackFailed => f.write_str("operation failed and automatic rollback failed"),
            Self::DependencyMissing => {
                f.write_str("required package dependency is missing or out of version range")
            }
            Self::DependencyInUse => {
                f.write_str("package is still required by another installed package")
            }
            Self::IncompatibleAbi => f.write_str("package ABI window is incompatible with host"),
            Self::IncompatibleArch => f.write_str("package architecture is incompatible with host"),
            Self::SourceMismatch => {
                f.write_str("package source identity or signer does not match installed origin")
            }
            Self::InvalidDna => f.write_str("application DNA failed fail-closed validation"),
            Self::NotInstalled => f.write_str("package is not installed"),
            Self::CleanEditionAiBlocked => {
                f.write_str("AI package blocked by Clean Edition policy without explicit opt-in")
            }
            Self::Crypto(err) => write!(f, "cryptographic error: {err}"),
        }
    }
}

impl core::error::Error for PkgError {}
