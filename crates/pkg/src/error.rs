// SPDX-License-Identifier: Apache-2.0
//! Error types for Ed25519-signed RusticOS package verification and atomic installation.

use core::fmt;

use rustic_crypto::CryptoError;

/// Errors returned by package codec, verification, installation, and rollback operations.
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
    /// SHA-256 digest over the canonical file table does not match `payload_sha256`.
    DigestMismatch,
    /// Package name, version string, or snapshot name violates safety rules.
    InvalidName,
    /// Package file path is relative, contains traversal/control bytes, duplicates, or conflicts.
    InvalidPath,
    /// Package exceeds maximum allowed file count or byte size bounds.
    TooLarge,
    /// Underlying [`crate::manager::PkgFs`] filesystem or snapshot operation failed.
    FsError,
    /// Filesystem write failed and automatic pre-install snapshot rollback also failed.
    RollbackFailed,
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
            Self::RollbackFailed => f.write_str("install failed and automatic rollback failed"),
            Self::Crypto(err) => write!(f, "cryptographic error: {err}"),
        }
    }
}

impl core::error::Error for PkgError {}
